#!/usr/bin/env python3
"""Check a fresh CLN/LND BTG regtest peer and private channel lifecycle."""
import argparse
import base64
from decimal import Decimal
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import signal
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("cln_pair", HERE / "check-cln-pair.py")
pair = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pair)
ROOT = pair.ROOT
CORE_PIN = pair.CORE_PIN
CLI_PIN = pair.CLI_PIN
FIXTURE_PIN = pair.FIXTURE_PIN
CLN_PIN = pair.CLN_PIN
LND_PIN = "ea1a2e41110d83640ffaff26473c9dce7ee1a4dcf805480619910ec16a9a60f8"
LNCLI_PIN = "45cf3f12073e637669668a5881760acb7eb6a80ec2e8abea5082e1aa9e03204c"
LEGACY_CORE_PIN = "30f22ab7adc834d88fef1f63e2d7087b4650f857b5f479d758ab083f8fdbdf9d"
LEGACY_CLI_PIN = "765e669e2ab5a5b222ec0d87f72f7302b6cdd21e5240d44c933e3742afc96aaa"
FIXTURE_KEY = pair.FIXTURE_KEY
FIXTURE_TIP = pair.FIXTURE_TIP
MODERN_RPC, LEGACY_RPC = 29834, 29835
MODERN_P2P = 29836
CLN_PORT = 29910
LND_GRPC, LND_REST, LND_P2P = 29920, 29921, 29922
FUND_SAT = 500_000
PUSH_MSAT = "100000000msat"
WATCHTIME = 3
FUNDING_CONFIRMATIONS = 6


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pin(path, expected):
    actual = sha256(path)
    if actual != expected:
        raise RuntimeError(f"SHA-256 mismatch for {path}: {actual}")
    return actual


def wait_for(predicate, label, seconds=90):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as exc:
            last = exc
        time.sleep(.25)
    raise RuntimeError(f"Timed out waiting for {label}: {last}")


def rpc(rpc_client, method, params=None):
    return rpc_client.call(method, params or {})


def rpc_bounded(rpc_client, method, params, seconds=120):
    def timeout(_signum, _frame):
        raise TimeoutError(f"CLN {method} exceeded {seconds}s deadline")
    previous = signal.signal(signal.SIGALRM, timeout)
    signal.alarm(seconds)
    try:
        return rpc_client.call(method, params)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def feature_bits(raw_hex):
    raw = bytes.fromhex(raw_hex or "")
    return [i for i in range(len(raw) * 8) if raw[-1 - i // 8] & (1 << (i % 8))]


class LegacyCore:
    def __init__(self, datadir, daemon, cli, scratch):
        self.name, self.datadir, self.daemon, self.cli = "legacy", datadir, daemon, cli
        self.rpcport, self.proc, self.log = LEGACY_RPC, None, None
        self.scratch = scratch

    def start(self):
        self.datadir.mkdir(parents=True, exist_ok=False)
        args = [str(self.daemon), f"-datadir={self.datadir}", "-regtest", "-server=1",
                "-daemon=0", "-printtoconsole=1", f"-rpcport={self.rpcport}",
                "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", "-dnsseed=0",
                "-discover=0", "-listenonion=0", "-par=2",
                "-listen=0", f"-connect=127.0.0.1:{MODERN_P2P}"]
        self.log = (self.scratch / "core-legacy.log").open("wb")
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=self.log,
                                     stderr=subprocess.STDOUT)
        wait_for(lambda: self.call("getblockchaininfo"), "legacy Core RPC", 60)

    def call(self, method, params=None):
        cookie = (self.datadir / "regtest" / ".cookie").read_text().strip()
        auth = base64.b64encode(cookie.encode()).decode()
        body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method,
                           "params": params if params is not None else []}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.rpcport}/", body,
            {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=90) as res:
            result = json.loads(res.read(), parse_float=Decimal)
        if result.get("error"):
            raise RuntimeError(f"legacy Core {method}: {result['error']}")
        return result["result"]

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.call("stop")
            except Exception:
                self.proc.terminate()
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self.log and not self.log.closed:
            self.log.close()


class LND:
    def __init__(self, binary, datadir, core, scratch):
        self.binary, self.datadir, self.core, self.scratch = binary, datadir, core, scratch
        self.proc = self.log = self.opener = None
        self.macaroon = datadir / "data/chain/bitcoin/regtest/admin.macaroon"
        self.argv = [str(binary), f"--lnddir={datadir}", "--bitcoin.regtest",
            "--bitcoin.node=bitcoind", f"--bitcoind.rpchost=127.0.0.1:{core.rpcport}",
            f"--bitcoind.rpccookie={core.datadir / 'regtest' / '.cookie'}",
            "--bitcoind.rpcpolling", "--bitcoind.blockpollinginterval=100ms",
            "--bitcoind.txpollinginterval=100ms", f"--rpclisten=127.0.0.1:{LND_GRPC}",
            f"--restlisten=127.0.0.1:{LND_REST}", f"--listen=127.0.0.1:{LND_P2P}",
            "--bitcoin.defaultremotedelay=3",
            "--nobootstrap", "--protocol.no-anchors", "--protocol.no-script-enforced-lease",
            "--protocol.no-any-segwit", "--alias=btg-cln-compat-probe"]

    def request(self, path, data=None, auth=True):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Grpc-Metadata-macaroon"] = self.macaroon.read_bytes().hex()
        req = urllib.request.Request(f"https://127.0.0.1:{LND_REST}{path}",
            None if data is None else json.dumps(data).encode(), headers)
        try:
            with self.opener.open(req, timeout=45) as response:
                result = json.load(response)
        except urllib.error.HTTPError as exc:
            body = exc.read(65536).decode("utf-8", "replace")
            raise RuntimeError(f"LND {path} HTTP {exc.code}: {body}") from exc
        if "error" in result:
            raise RuntimeError(f"LND {path}: {result['error']}")
        return result

    def request_stream(self, path, data, seconds=180):
        headers = {"Content-Type": "application/json",
                   "Grpc-Metadata-macaroon": self.macaroon.read_bytes().hex()}
        req = urllib.request.Request(f"https://127.0.0.1:{LND_REST}{path}",
            json.dumps(data).encode(), headers)
        with self.opener.open(req, timeout=seconds) as response:
            for _ in range(100):
                line = response.readline(1_000_001)
                if not line or len(line) > 1_000_000:
                    raise RuntimeError(f"LND stream {path} ended without a terminal result")
                envelope = json.loads(line)
                if "error" in envelope:
                    raise RuntimeError(f"LND stream {path}: {envelope['error']}")
                result = envelope.get("result", {})
                if result.get("status") == "FAILED":
                    raise RuntimeError(f"LND payment failed: {result.get('failure_reason')}")
                if result.get("status") == "SUCCEEDED":
                    return result
        raise RuntimeError(f"LND stream {path} exceeded finite event limit")

    def start(self, core_height):
        self.datadir.mkdir(parents=True, exist_ok=False)
        self.log = (self.scratch / "lnd.log").open("wb")
        self.proc = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL,
                                     stdout=self.log, stderr=subprocess.STDOUT)
        cert = self.datadir / "tls.cert"
        def state_ready():
            if self.proc.poll() is not None or not cert.exists():
                return False
            self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
            try:
                return self.request("/v1/state", auth=False).get("state") == "NON_EXISTING"
            except Exception:
                return False
        wait_for(state_ready, "fresh LND TLS wallet API", 90)
        seed = self.request("/v1/genseed", auth=False)
        password = base64.b64encode(__import__("os").urandom(32)).decode()
        self.request("/v1/initwallet", {"wallet_password": password,
                     "cipher_seed_mnemonic": seed["cipher_seed_mnemonic"]}, auth=False)
        def synced():
            if self.proc.poll() is not None or not self.macaroon.exists():
                return False
            try:
                info = self.request("/v1/getinfo")
                return info if info.get("synced_to_chain") and int(info["block_height"]) == core_height() else False
            except Exception:
                return False
        return wait_for(synced, "LND sync to qualified legacy Core tip", 180)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.request("/v1/stop")
            except Exception:
                self.proc.terminate()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self.log and not self.log.closed:
            self.log.close()


def find_spender(core, txid, vout):
    for spend_id in core.call("getrawmempool"):
        try:
            spend = core.call("getrawtransaction", [spend_id, True])
        except Exception:
            continue
        if any(vin.get("txid") == txid and vin.get("vout") == vout for vin in spend.get("vin", [])):
            return spend
    return None


def require_mixed_channel(cln_channel, lnd_channel, channel_id, channel_point):
    pair.require_private_srk(cln_channel)
    if (cln_channel["channel_id"] != channel_id
            or f"{cln_channel['funding_txid']}:{cln_channel['funding_outnum']}" != channel_point
            or lnd_channel["channel_point"] != channel_point
            or lnd_channel.get("active") is not True
            or lnd_channel.get("private") is not True
            or lnd_channel.get("commitment_type") != "STATIC_REMOTE_KEY"):
        raise RuntimeError(f"Mixed peers did not confirm private static remote key for {channel_point}")


def enabled_edge(lnd, channel):
    edge = lnd.request(f"/v1/graph/edge/{channel['chan_id']}")
    if (edge.get("channel_id") == channel["chan_id"]
            and edge.get("chan_point") == channel["channel_point"]
            and all((edge.get(side) or {}).get("disabled") is False
                    for side in ("node1_policy", "node2_policy"))):
        return edge
    return None


def open_srk_channel(core, cln, lnd, peer_id, sink, evidence, confirmed_blocks, label):
    started = rpc(cln.rpc, "fundchannel_start", {"id": peer_id, "amount": FUND_SAT,
        "announce": False, "channel_type": [12], "push_msat": PUSH_MSAT,
        "feerate": "2000perkb"})
    ctype = started.get("channel_type", {})
    bits = sorted(ctype.get("bits", []))
    if bits not in ([12], [12, 46]):
        try:
            rpc(cln.rpc, "fundchannel_cancel", {"id": peer_id})
        except Exception:
            pass
        raise RuntimeError(f"{label} did not negotiate an allowed type before funding: {ctype}")
    prepared = rpc(cln.rpc, "txprepare", {"outputs": [{started["funding_address"]: FUND_SAT}],
                                           "feerate": "2000perkb"})
    complete = rpc(cln.rpc, "fundchannel_complete", {"id": peer_id, "psbt": prepared["psbt"]})
    if complete.get("commitments_secured") is not True:
        raise RuntimeError(f"{label} commitments were not secured: {complete}")
    sent = rpc(cln.rpc, "txsend", {"txid": prepared["txid"]})
    txid, raw = sent["txid"], sent["tx"]
    tx = core.call("decoderawtransaction", [raw])
    if not any(v["scriptPubKey"]["hex"] == started["scriptpubkey"] and v["value"] == FUND_SAT / 100_000_000
               for v in tx["vout"]):
        raise RuntimeError(f"{label} funding transaction missed the negotiated script/amount")
    outnum = next(v["n"] for v in tx["vout"] if v["scriptPubKey"]["hex"] == started["scriptpubkey"])
    sigs = pair.assert_forkid(tx, f"{label} funding")
    prevouts = pair.capture_input_prevouts(core, tx, evidence, f"{label}-funding", confirmed_blocks)
    confirmation = pair.tx_block(core, txid, sink, evidence, f"{label}-funding")
    confirmed_blocks[txid] = confirmation["blockhash"]
    pair.wait_synced(core, cln)
    cln_channel = pair.wait_channel(cln.rpc, peer_id, "CHANNELD_NORMAL", 120)
    delay = cln_channel.get("our_to_self_delay")
    if delay != WATCHTIME:
        raise RuntimeError(f"{label} CLN to-self delay {delay} differs from short test delay {WATCHTIME}")
    channel_point = f"{txid}:{outnum}"
    lnd_channel = wait_for(lambda: next((c for c in lnd.request("/v1/channels").get("channels", [])
                                         if c.get("channel_point") == channel_point and c.get("active")), None),
                           f"{label} LND channel active", 120)
    require_mixed_channel(cln_channel, lnd_channel, complete["channel_id"], channel_point)
    return {"txid": txid, "tx": pair.save_hex(evidence, f"{label}-funding", raw),
        "channel_id": complete["channel_id"], "channel_point": f"{txid}:{outnum}",
        "commitments_secured": complete["commitments_secured"],
        "cln_to_self_delay": delay,
        "negotiated_channel_type": ctype, "forkid_signatures": sigs,
        "input_prevouts": prevouts,
        "confirmation": {k: v for k, v in confirmation.items() if k != "transaction"}}


def save_summary(path, obj):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(obj, indent=2,
        default=lambda value: float(value) if isinstance(value, Decimal) else str(value)) + "\n",
        encoding="utf-8")
    temp.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lightningd", type=Path, required=True)
    parser.add_argument("--install-root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=ROOT / "artifacts" / "candidate-02" / "files.sha256")
    parser.add_argument("--lnd", type=Path, default=ROOT / "build" / "lnd-build38" / "lnd")
    parser.add_argument("--lncli", type=Path, default=ROOT / "build" / "lnd-build38" / "lncli")
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    pair.require_namespace()
    for port in (MODERN_RPC, LEGACY_RPC, MODERN_P2P, CLN_PORT, LND_GRPC, LND_REST, LND_P2P):
        pair.require_free_port(port)
    if args.evidence.exists() or args.evidence.is_symlink() or args.evidence.parent.exists():
        raise SystemExit(f"Evidence destination must be fresh: {args.evidence.parent}")
    lightningd = args.lightningd.resolve(strict=True)
    lnd_binary, lncli_binary = args.lnd.resolve(strict=True), args.lncli.resolve(strict=True)
    install_root = args.install_root.resolve(strict=True)
    cln_hash = pin(lightningd, CLN_PIN)
    lnd_hash, lncli_hash = pin(lnd_binary, LND_PIN), pin(lncli_binary, LNCLI_PIN)
    manifest_hashes = pair.verify_manifest(install_root, args.manifest, lightningd)
    modern = ROOT / "build" / "core-31.1" / "bitcoind"
    modern_cli = ROOT / "build" / "core-31.1" / "bitcoin-cli"
    legacy = ROOT / "build" / "core-0.21.3" / "bgoldd"
    legacy_cli = ROOT / "build" / "core-0.21.3" / "bgold-cli"
    fixture = ROOT / "build" / "fixtures" / "btg21-regtest-0-2056.dat"
    pins = {"core_31_1": pin(modern, CORE_PIN), "bitcoin_cli_31_1": pin(modern_cli, CLI_PIN),
            "core_0_21_3": pin(legacy, LEGACY_CORE_PIN),
            "bgold_cli_0_21_3": pin(legacy_cli, LEGACY_CLI_PIN),
            "fixture": pin(fixture, FIXTURE_PIN)}
    os.umask(0o077)
    args.evidence.parent.mkdir(parents=True, exist_ok=False)
    evidence = args.evidence.parent
    scratch = Path(__import__("tempfile").mkdtemp(prefix="btg-core-lightning-cln-lnd."))
    scratch.chmod(0o700)
    core = pair.Node("regtest-a", "regtest", scratch / "core-modern", modern, modern_cli,
                     scratch, listen_port=MODERN_P2P, loadblock=fixture)
    old_core = LegacyCore(scratch / "core-legacy", legacy, legacy_cli, scratch)
    cln = lnd = None
    result = {"status": "RUNNING", "scratch": str(scratch), "runtime": {
        **pins, "lightningd": cln_hash, "lnd": lnd_hash, "lncli": lncli_hash,
        "candidate_manifest": manifest_hashes,
        "candidate_version": subprocess.run([str(lightningd), "--version"], capture_output=True, text=True, check=True).stdout.strip(),
        "lnd_version": subprocess.run([str(lnd_binary), "--version"], capture_output=True, text=True, check=True).stdout.strip(),
        "lncli_version": subprocess.run([str(lncli_binary), "--version"], capture_output=True, text=True, check=True).stdout.strip()},
        "network": "private loopback only", "channel_amount_sat": FUND_SAT, "push_msat": PUSH_MSAT,
        "events": {}}
    try:
        core.start()
        wait_for(lambda: core.call("getbestblockhash") == FIXTURE_TIP, "Core 31.1 fixture tip H2056")
        old_core.start()
        wait_for(lambda: old_core.call("getblockcount") == 2056 and
                 old_core.call("getbestblockhash") == FIXTURE_TIP, "Core 0.21.3 sync from Core 31.1", 180)
        core_info, old_info = core.call("getnetworkinfo"), old_core.call("getnetworkinfo")
        core_peers, old_peers = core.call("getpeerinfo"), old_core.call("getpeerinfo")
        sink = core.call("decodescript", ["0014" + "18" * 20])["address"]
        core.call("generatetoaddress", [1, sink])
        wait_for(lambda: old_core.call("getblockcount") == 2057 and
                 old_core.call("getbestblockhash") == core.call("getbestblockhash"),
                 "legacy Core sync at H2057", 120)
        result["events"]["core_pair"] = {"tip_height": 2057,
            "tip_hash": core.call("getbestblockhash"), "core_31_1": core.call("getblockchaininfo"),
            "core_0_21_3": old_core.call("getblockchaininfo"),
            "network_31_1": core_info, "network_0_21_3": old_info,
            "peer_31_1": core_peers, "peer_0_21_3": old_peers,
            "shared_h2001": core.call("getblockhash", [2001]) == old_core.call("getblockhash", [2001])}
        lnd = LND(lnd_binary, scratch / "lnd", old_core, scratch)
        lnd_info = lnd.start(lambda: old_core.call("getblockcount"))
        cln = pair.CLN("cln", lightningd, scratch / "cln", core, CLN_PORT, scratch)
        cln_info = cln.start()
        pair.wait_synced(core, cln)
        if cln_info.get("network") != "btg-regtest" or lnd_info.get("chains", [{}])[0].get("network") != "regtest":
            raise RuntimeError(f"Nodes selected unexpected networks: CLN={cln_info}, LND={lnd_info}")
        wallet_funding = pair.fund_wallet(core, cln, sink, evidence)
        wallet_funding["raw"] = pair.save_hex(evidence, "cln-wallet-funding", wallet_funding.pop("raw_hex"))
        wallet_funding["block"] = pair.save_hex(evidence, "cln-wallet-funding-block", wallet_funding.pop("block_raw"))
        result["events"]["cln_wallet_funding"] = wallet_funding
        cln_features = cln_info.get("our_features", {})
        cln_bits = {name: feature_bits(bits) for name, bits in cln_features.items() if isinstance(bits, str)}
        lnd_features = lnd_info.get("features", {})
        lnd_bits = sorted(int(bit) for bit in lnd_features if str(bit).isdigit())
        result["events"]["feature_sets"] = {"cln_getinfo_our_features": cln_features,
            "cln_decoded_bits": cln_bits, "lnd_getinfo_features": lnd_features,
            "lnd_decoded_bits": lnd_bits, "lnd_getinfo": lnd_info}
        save_summary(args.evidence, result)

        peer_id = lnd_info["identity_pubkey"]
        rpc(cln.rpc, "connect", {"id": peer_id, "host": f"127.0.0.1:{LND_P2P}"})
        wait_for(lambda: any(p.get("id") == peer_id for p in rpc(cln.rpc, "listpeers")["peers"]),
                 "explicit CLN-to-LND loopback connection", 60)
        lnd_peers = wait_for(lambda: (lambda x: x if any(p.get("pub_key") == cln_info["id"] for p in x.get("peers", [])) else False)(lnd.request("/v1/peers")),
                             "LND sees CLN loopback peer", 60)
        result["events"]["explicit_peer"] = {"cln_peer": peer_id, "cln_endpoint": f"127.0.0.1:{LND_P2P}",
            "lnd_peer": cln_info["id"], "lnd_endpoint": f"127.0.0.1:{CLN_PORT}", "lnd_peers": lnd_peers}
        common_static = 12 in cln_bits.get("init", []) and (12 in lnd_bits or 13 in lnd_bits)
        result["events"]["static_remotekey_preflight"] = {"cln_advertises_bit12": 12 in cln_bits.get("init", []),
            "lnd_advertises_bit12_or_13": 12 in lnd_bits or 13 in lnd_bits,
            "preflight_compatible": common_static}
        if common_static:
            negotiated = rpc(cln.rpc, "fundchannel_start", {"id": peer_id, "amount": FUND_SAT,
                "announce": False, "channel_type": [12], "push_msat": PUSH_MSAT,
                "feerate": "2000perkb"})
            ctype = negotiated.get("channel_type", {})
            bits = sorted(ctype.get("bits", []))
            result["events"]["fundchannel_start"] = {"accepted": True,
                "requested_channel_type_bits": [12], "negotiated_channel_type": ctype,
                "funding_address": negotiated.get("funding_address"),
                "scriptpubkey": negotiated.get("scriptpubkey"),
                "warning_usage": negotiated.get("warning_usage")}
            if bits not in ([12], [12, 46]):
                try:
                    rpc(cln.rpc, "fundchannel_cancel", {"id": peer_id})
                except Exception:
                    pass
                result["status"] = "NO_QUALIFIED_CHANNEL_TYPE"
                result["reason"] = f"CLN did not negotiate an allowed static-remote-key channel type: {ctype}"
                result["funding_broadcast"] = False
                save_summary(args.evidence, result)
                raise SystemExit(result["reason"])
            funding_tx = rpc(cln.rpc, "txprepare", {"outputs": [{negotiated["funding_address"]: FUND_SAT}],
                                                     "feerate": "2000perkb"})
            completed = rpc(cln.rpc, "fundchannel_complete", {"id": peer_id, "psbt": funding_tx["psbt"]})
            if completed.get("commitments_secured") is not True:
                raise RuntimeError(f"CLN did not secure channel commitments: {completed}")
            sent = rpc(cln.rpc, "txsend", {"txid": funding_tx["txid"]})
            txid = sent.get("txid", funding_tx["txid"])
            funding_raw = core.call("getrawtransaction", [txid, False])
            funding = core.call("decoderawtransaction", [funding_raw])
            funding_sigs = pair.assert_forkid(funding, "CLN-to-LND channel funding")
            prevouts = pair.capture_input_prevouts(core, funding, evidence, "funding",
                {wallet_funding["txid"]: wallet_funding["blockhash"]})
            confirmed = pair.tx_block(core, txid, sink, evidence, "funding")
            wait_for(lambda: old_core.call("getblockcount") == core.call("getblockcount") and
                     old_core.call("getbestblockhash") == core.call("getbestblockhash"), "Core pair follow funding")
            result["events"]["funding"] = {"txid": txid,
                "tx": pair.save_hex(evidence, "funding-tx", funding_raw), "channel_id": completed["channel_id"],
                "commitments_secured": completed["commitments_secured"],
                "forkid_signatures": funding_sigs, "input_prevouts": prevouts,
                "confirmation": {k: v for k, v in confirmed.items() if k != "transaction"},
                "prepared_psbt_sha256": hashlib.sha256(funding_tx["psbt"].encode()).hexdigest()}
            pair.wait_synced(core, cln)
            wait_for(lambda: (lambda cs: cs if any(c.get("channel_id") == completed["channel_id"] and c.get("state") == "CHANNELD_NORMAL" for c in cs) else False)(rpc(cln.rpc, "listpeerchannels").get("channels", [])),
                     "CLN channel normal", 120)
            outnum = next(v["n"] for v in funding["vout"] if v["scriptPubKey"]["hex"] == negotiated["scriptpubkey"])
            wait_for(lambda: (lambda cs: cs if any(c.get("channel_point") == f"{txid}:{outnum}" and c.get("active") for c in cs) else False)(lnd.request("/v1/channels").get("channels", [])),
                     "LND channel active", 120)
            funding_confirm_height = core.call("getblockheader", [confirmed["blockhash"], True])["height"]
            current_height = core.call("getblockcount")
            additional = max(0, FUNDING_CONFIRMATIONS - (current_height - funding_confirm_height + 1))
            if additional:
                core.call("generatetoaddress", [additional, sink])
            wait_for(lambda: old_core.call("getblockcount") == core.call("getblockcount") and
                     old_core.call("getbestblockhash") == core.call("getbestblockhash"),
                     "legacy Core six-confirmation tip")
            pair.wait_synced(core, cln)
            lnd_info = wait_for(lambda: (lambda info: info if info.get("synced_to_chain") and
                int(info.get("block_height", -1)) == core.call("getblockcount") else False)(
                    lnd.request("/v1/getinfo")), "LND six-confirmation tip", 120)
            lnd_channels_active = lnd.request("/v1/channels").get("channels", [])
            lnd_channel = next(c for c in lnd_channels_active if c.get("channel_point") == f"{txid}:{outnum}")
            cln_channel = next(c for c in pair.peer_channels(cln.rpc, peer_id)
                               if c.get("channel_id") == completed["channel_id"])
            if cln_channel.get("our_to_self_delay") != WATCHTIME:
                raise RuntimeError(f"CLN to-self delay {cln_channel.get('our_to_self_delay')} differs from test delay {WATCHTIME}")
            require_mixed_channel(cln_channel, lnd_channel, completed["channel_id"], f"{txid}:{outnum}")
            graph_edge = wait_for(lambda: enabled_edge(lnd, lnd_channel),
                                  "both LND private channel policies enabled", 90)
            result["events"]["active_channel_views"] = {"lnd": lnd_channel,
                "lnd_graph_edge": graph_edge, "cln": cln_channel,
                "funding_confirmation_height": funding_confirm_height,
                "funding_confirmations": core.call("getblockcount") - funding_confirm_height + 1,
                "lnd_synced_height": lnd_info.get("block_height")}
            save_summary(args.evidence, result)
            confirmed_blocks = {wallet_funding["txid"]: wallet_funding["blockhash"],
                                txid: confirmed["blockhash"]}
            lnd_invoice = lnd.request("/v1/invoices", {"value": "10000", "memo": "CLN to LND mixed peer"})
            lnd_hash = base64.b64decode(lnd_invoice["r_hash"]).hex()
            paid_lnd = rpc(cln.rpc, "pay", {"bolt11": lnd_invoice["payment_request"]})
            if paid_lnd.get("status") != "complete" or paid_lnd.get("payment_hash") != lnd_hash:
                raise RuntimeError(f"CLN to LND payment did not complete: {paid_lnd}")
            lnd_invoice_detail = wait_for(lambda: (lambda d: d if d.get("state") == "SETTLED" else False)(
                lnd.request("/v1/invoice/" + lnd_hash)), "LND invoice settled from CLN", 60)
            lnd_channel_after_settle = wait_for(lambda: (lambda c: c if not c.get("pending_htlcs") and
                int(c.get("unsettled_balance", 0)) == 0 else False)(next(c for c in
                    lnd.request("/v1/channels").get("channels", [])
                    if c.get("channel_point") == f"{txid}:{outnum}")),
                "LND channel commitment settles CLN-to-LND payment", 90)
            result["events"]["cln_to_lnd"] = {"payment_hash": lnd_hash,
                "status": paid_lnd["status"], "lnd_invoice_state": lnd_invoice_detail.get("state"),
                "lnd_amount_paid_sat": lnd_invoice_detail.get("amt_paid_sat"),
                "lnd_channel_after_settlement": lnd_channel_after_settle}
            save_summary(args.evidence, result)
            cln_invoice = rpc(cln.rpc, "invoice", {"amount_msat": "10000000msat",
                "label": "mixed-lnd-to-cln", "description": "LND to CLN mixed peer",
                "exposeprivatechannels": True})
            lnd_channel_after = result["events"]["cln_to_lnd"]["lnd_channel_after_settlement"]
            chan_id = int(lnd_channel_after["chan_id"])
            if not lnd_channel_after.get("active") or int(lnd_channel_after.get("local_balance", 0)) < 10_000:
                raise RuntimeError(f"LND private channel has insufficient local balance after settlement: {lnd_channel_after}")
            paid_cln = lnd.request_stream("/v2/router/send", {"payment_request": cln_invoice["bolt11"],
                "timeout_seconds": 90, "fee_limit_sat": "1000", "outgoing_chan_ids": [chan_id]})
            cln_paid_invoice = wait_for(lambda: (lambda x: x if x.get("invoices") and
                x["invoices"][0].get("status") == "paid" else False)(
                    rpc(cln.rpc, "listinvoices", {"label": "mixed-lnd-to-cln"})),
                "CLN invoice paid from LND", 60)
            if (int(lnd_invoice_detail["amt_paid_sat"]) != 10_000
                    or int(paid_cln["value_sat"]) != 10_000
                    or paid_cln["payment_hash"] != cln_invoice["payment_hash"]):
                raise RuntimeError("Mixed payments did not match the two 10,000-sat invoices")
            result["events"]["payments"] = {
                "cln_to_lnd": {"payment_hash": lnd_hash, "status": paid_lnd["status"],
                    "lnd_invoice_state": lnd_invoice_detail.get("state"),
                    "lnd_amount_paid_sat": lnd_invoice_detail.get("amt_paid_sat")},
                "lnd_to_cln": {"payment_hash": cln_invoice["payment_hash"],
                    "status": paid_cln.get("status"), "value_sat": paid_cln.get("value_sat"),
                    "cln_invoice_status": cln_paid_invoice["invoices"][0].get("status")}}
            save_summary(args.evidence, result)

            mutual = rpc_bounded(cln.rpc, "close", {"id": completed["channel_id"],
                "unilateraltimeout": 0, "feerange": ["1000perkb", "50000perkb"]}, 120)
            if mutual.get("type") != "mutual" or not mutual.get("txs"):
                raise RuntimeError(f"Expected cooperative close with LND: {mutual}")
            mutual_tx = core.call("decoderawtransaction", [mutual["txs"][0]])
            mutual_sigs = pair.assert_forkid(mutual_tx, "CLN/LND cooperative close")
            mutual_prevouts = pair.capture_input_prevouts(core, mutual_tx, evidence,
                "mutual-close", confirmed_blocks)
            close_fee_sat = int((sum(Decimal(str(p["amount"])) for p in mutual_prevouts) -
                                 sum(Decimal(str(v["value"])) for v in mutual_tx["vout"])) * 100_000_000)
            if not 0 <= close_fee_sat <= 10_000:
                raise RuntimeError(f"Cooperative close fee {close_fee_sat} sat outside [0,10000]")
            mutual_confirm = pair.tx_block(core, mutual["txids"][0], sink, evidence, "mutual-close")
            confirmed_blocks[mutual["txids"][0]] = mutual_confirm["blockhash"]
            wait_for(lambda: old_core.call("getblockcount") == core.call("getblockcount") and
                     old_core.call("getbestblockhash") == core.call("getbestblockhash"),
                     "legacy Core follows cooperative close")
            result["events"]["cooperative_close"] = {"txid": mutual["txids"][0],
                "tx": pair.save_hex(evidence, "mutual-close", mutual["txs"][0]),
                "forkid_signatures": mutual_sigs, "input_prevouts": mutual_prevouts,
                "feerange": ["1000perkb", "50000perkb"], "fee_sat": close_fee_sat,
                "confirmation": {k: v for k, v in mutual_confirm.items() if k != "transaction"}}
            save_summary(args.evidence, result)

            rpc(cln.rpc, "connect", {"id": peer_id, "host": f"127.0.0.1:{LND_P2P}"})
            wait_for(lambda: any(p.get("id") == peer_id and p.get("connected")
                for p in rpc(cln.rpc, "listpeers")["peers"]), "CLN reconnects to LND after cooperative close", 60)
            wait_for(lambda: any(p.get("pub_key") == cln_info["id"]
                for p in lnd.request("/v1/peers").get("peers", [])),
                "LND sees CLN after cooperative close", 60)
            result["events"]["peer_reconnect_after_close"] = {"cln_peer": peer_id,
                "endpoint": f"127.0.0.1:{LND_P2P}", "connected": True}
            second = open_srk_channel(core, cln, lnd, peer_id, sink, evidence,
                                      confirmed_blocks, "forceclose")
            result["events"]["second_channel"] = second
            lnd.stop()
            wait_for(lambda: not any(p.get("connected") for p in
                rpc(cln.rpc, "listpeers")["peers"] if p.get("id") == peer_id),
                "LND offline before CLN force-close", 45)
            forced = rpc(cln.rpc, "close", {"id": second["channel_id"], "unilateraltimeout": 1})
            if forced.get("type") != "unilateral" or not forced.get("txs"):
                raise RuntimeError(f"Expected CLN unilateral force close after LND shutdown: {forced}")
            commitment_id, commitment_raw = forced["txids"][0], forced["txs"][0]
            commitment = core.call("decoderawtransaction", [commitment_raw])
            commitment_sigs = pair.assert_forkid(commitment, "CLN/LND force-close commitment")
            commitment_prevouts = pair.capture_input_prevouts(core, commitment, evidence,
                "force-close", confirmed_blocks)
            commitment_confirm = pair.tx_block(core, commitment_id, sink, evidence, "force-close")
            confirmed_blocks[commitment_id] = commitment_confirm["blockhash"]
            delayed = [v for v in commitment["vout"] if v["value"] > 0 and
                v["scriptPubKey"].get("type") == "witness_v0_scripthash"]
            if len(delayed) != 1:
                raise RuntimeError(f"Could not identify unique delayed force-close output: {delayed}")
            commitment_height = core.call("getblockheader", [commitment_confirm["blockhash"], True])["height"]
            result["events"]["force_close"] = {"txid": commitment_id,
                "tx": pair.save_hex(evidence, "force-close", commitment_raw),
                "forkid_signatures": commitment_sigs, "input_prevouts": commitment_prevouts,
                "delayed_output": delayed[0], "confirmation_height": commitment_height,
                "confirmation": {k: v for k, v in commitment_confirm.items() if k != "transaction"}}
            mined, sweep = [], None
            for _ in range(12):
                core.call("generatetoaddress", [1, sink])
                height = core.call("getblockcount")
                mined.append(height)
                wait_for(lambda: old_core.call("getblockcount") == core.call("getblockcount") and
                         old_core.call("getbestblockhash") == core.call("getbestblockhash"),
                         f"Core 0.21.3 follows sweep wait block {height}", 45)
                sweep = find_spender(core, commitment_id, delayed[0]["n"])
                if sweep:
                    break
            if not sweep:
                raise RuntimeError(f"No CSV sweep appeared within 12 blocks: {mined}")
            sweep_sigs = pair.assert_forkid(sweep, "CLN/LND force-close CSV sweep")
            csv_sequence = sweep["vin"][0]["sequence"]
            if csv_sequence != WATCHTIME or sweep["locktime"] != 0:
                raise RuntimeError(f"Force-close sweep sequence/locktime mismatch: {sweep['vin'][0]}")
            sweep_prevouts = pair.capture_input_prevouts(core, sweep, evidence,
                "csv-sweep", confirmed_blocks)
            sweep_raw = core.call("getrawtransaction", [sweep["txid"], False])
            sweep_confirm = pair.tx_block(core, sweep["txid"], sink, evidence, "csv-sweep")
            wait_for(lambda: old_core.call("getblockcount") == core.call("getblockcount") and
                     old_core.call("getbestblockhash") == core.call("getbestblockhash"),
                     "Core 0.21.3 follows final sweep block")
            old_sweep_block = old_core.call("getblock", [sweep_confirm["blockhash"], False])
            if old_sweep_block != core.call("getblock", [sweep_confirm["blockhash"], False]):
                raise RuntimeError("Core 0.21.3 final sweep block bytes differ from Core 31.1")
            result["events"]["csv_sweep"] = {"txid": sweep["txid"],
                "tx": pair.save_hex(evidence, "csv-sweep", sweep_raw),
                "spent_outpoint": f"{commitment_id}:{delayed[0]['n']}",
                "watchtime_blocks": WATCHTIME, "input_sequence_blocks": csv_sequence,
                "commitment_confirmation_height": commitment_height,
                "sweep_observed_height": height, "maturity_height": commitment_height + csv_sequence,
                "forkid_signatures": sweep_sigs, "input_prevouts": sweep_prevouts,
                "mined_heights": mined,
                "confirmation_block_legacy": pair.save_hex(evidence, "csv-sweep-legacy-block", old_sweep_block),
                "confirmation": {k: v for k, v in sweep_confirm.items() if k != "transaction"}}
            result["funding_broadcast"] = True
            save_summary(args.evidence, result)
        else:
            result["events"]["fundchannel_start"] = {"accepted": False, "attempted": False,
                "reason": "No common static-remote-key init feature; funding was not created or broadcast."}
            result["status"] = "NO_COMMON_STATIC_REMOTE_KEY"
            result["funding_broadcast"] = False
            save_summary(args.evidence, result)
    except BaseException as exc:
        if result["status"] == "NO_QUALIFIED_CHANNEL_TYPE":
            raise
        result["status"] = "FAILED"
        result["error"] = f"{type(exc).__name__}: {exc}"
        try:
            save_summary(args.evidence, result)
        except Exception:
            pass
        raise
    finally:
        if cln:
            cln.stop()
        if lnd:
            lnd.stop()
        old_core.stop()
        core.stop()
    result["exits"] = {"cln": cln.proc.returncode if cln and cln.proc else None,
        "lnd": lnd.proc.returncode if lnd and lnd.proc else None,
        "core_0_21_3": old_core.proc.returncode if old_core.proc else None,
        "core_31_1": core.proc.returncode if core.proc else None}
    if any(code != 0 for code in result["exits"].values()):
        result["status"] = "FAILED"
        result["error"] = f"Unexpected process exits: {result['exits']}"
    elif result["status"] == "RUNNING" and result.get("funding_broadcast"):
        result["status"] = "PASS"
    save_summary(args.evidence, result)
    if result["status"] != "PASS":
        raise SystemExit(result.get("error", result["status"]))
    print(json.dumps({"status": result["status"], "evidence": str(args.evidence),
                      "events": {k: result["events"].get(k) for k in ("feature_sets", "explicit_peer", "static_remotekey_preflight", "fundchannel_start")}}, indent=2))


if __name__ == "__main__":
    main()
