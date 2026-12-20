#!/usr/bin/env python3
"""Exercise two BTG CLN nodes through wallet, channel, restart and onchain RPCs."""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

from pyln.client import LightningRpc, RpcError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from core_environment.qualify import Node, wait_for


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_KEY = "cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW"
FIXTURE_TIP = "0748f4f8560d29c4f9d316af0e1544cc7d3999444600b473e22e8c614ce5911e"
CLN_PIN = "9a67604a53476e09014474aab797bd50337e90ff0386831c7ec31003332fea0d"
MANIFEST_PIN = "58c2f65ce402c592459cac82e0d04a7fe4b8ce72496a1ad54d58614bd53663db"
CORE_PIN = "65a606a77ff19db61ca0eb49e4923b9b3f2d803d89ead06457f770da0db003f0"
CLI_PIN = "292b60a7a63fcb93fa0a8a92f632894be44486bfcc769ea230ba349f12aa3881"
FIXTURE_PIN = "4e0c4165cf373315e25fb2b8ab015070eeced2a4be884e74b7598d932b94f8e0"
WATCHTIME = 3
CORE_RPC = 29834
CLN_P2P = {"alice": 29910, "bob": 29911}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pin(path, expected):
    actual = sha256(path)
    if actual != expected:
        raise RuntimeError(f"SHA-256 mismatch for {path}: {actual}")
    return actual


def verify_manifest(install_root, manifest, lightningd=None):
    expected = (install_root / "usr/local/bin/lightningd").resolve(strict=True)
    if lightningd is not None and lightningd != expected:
        raise RuntimeError("The selected daemon must belong to the verified installation")
    pin(manifest, MANIFEST_PIN)
    entries = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        digest, relative = line.split(maxsplit=1)
        entries[relative] = pin(install_root / relative, digest)
    return entries


def pyln_launcher(requested):
    # Resolve the directory only. Different venv launchers can link to the same Python.
    launcher = Path(sys.executable)
    if (launcher.parent.resolve() != requested.parent.resolve(strict=True)
            or not launcher.samefile(requested)):
        raise RuntimeError(f"Run with the selected pyln interpreter {requested}")
    return launcher


def require_private_srk(*channels):
    for channel in channels:
        bits = sorted(channel.get("channel_type", {}).get("bits", []))
        if channel.get("private") is not True or bits not in ([12], [12, 46]):
            raise RuntimeError(f"Expected private static remote key, got {bits}, private={channel.get('private')}")


def require_namespace():
    links = json.loads(subprocess.check_output(["/usr/sbin/ip", "-j", "link"]))
    routes4 = subprocess.check_output(["/usr/sbin/ip", "-4", "route", "show"], text=True).strip()
    routes6 = subprocess.check_output(["/usr/sbin/ip", "-6", "route", "show"], text=True).strip()
    if [link["ifname"] for link in links] != ["lo"] or routes4 or routes6:
        raise RuntimeError("Run in a private network namespace with only loopback")
    subprocess.run(["/usr/sbin/ip", "link", "set", "lo", "up"], check=True)


def require_free_port(port):
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            raise RuntimeError(f"Loopback port already occupied: {port}") from exc


def save_hex(directory, name, value):
    raw = value.removeprefix("0x").strip().lower()
    if len(raw) % 2 or not raw or any(c not in "0123456789abcdef" for c in raw):
        raise RuntimeError(f"Expected raw hex for {name}")
    path = directory / f"{name}.hex"
    path.write_text(raw + "\n", encoding="ascii")
    return {"file": path.name, "sha256": sha256(path), "bytes": len(raw) // 2}


def wait_rpc(rpc, proc, label):
    deadline = time.monotonic() + 60
    last = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{label} exited during startup: {proc.returncode}")
        try:
            return rpc.getinfo()
        except (OSError, RpcError) as exc:
            last = exc
            time.sleep(0.25)
    raise RuntimeError(f"{label} RPC startup timed out: {last}")


class CLN:
    def __init__(self, name, lightningd, lightning_dir, core, port, scratch):
        self.name = name
        self.lightningd = lightningd
        self.lightning_dir = lightning_dir
        self.core = core
        self.port = port
        self.scratch = scratch
        self.proc = None
        self.log = None
        self.rpc = LightningRpc(str(lightning_dir / "btg-regtest" / "lightning-rpc"))

    def start(self):
        args = [
            str(self.lightningd), "--developer", "--dev-bitcoind-poll=1",
            "--network=btg-regtest", f"--lightning-dir={self.lightning_dir}",
            f"--bind-addr=127.0.0.1:{self.port}", "--disable-dns",
            f"--bitcoin-cli={self.core.cli}", f"--bitcoin-datadir={self.core.datadir}",
            "--bitcoin-rpcconnect=127.0.0.1", f"--bitcoin-rpcport={self.core.rpcport}",
            f"--watchtime-blocks={WATCHTIME}", "--funding-confirms=1",
        ]
        self.log = (self.scratch / f"{self.name}.log").open("ab")
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                     stdout=self.log, stderr=subprocess.STDOUT)
        return wait_rpc(self.rpc, self.proc, self.name)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.rpc.call("stop", {})
            except (OSError, RpcError):
                self.proc.terminate()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                self.proc.wait(timeout=10)
        if self.log and not self.log.closed:
            self.log.close()


def rpc(rpc_client, method, params=None):
    return rpc_client.call(method, params or {})


def peer_channels(rpc_client, peer_id):
    return [c for c in rpc(rpc_client, "listpeerchannels").get("channels", [])
            if c["peer_id"] == peer_id]


def wait_channel(rpc_client, peer_id, state, seconds=90):
    found = {}

    def ready():
        channels = peer_channels(rpc_client, peer_id)
        match = next((c for c in channels if c.get("state") == state), None)
        if match:
            found.update(match)
            return True
        return False

    wait_for(ready, f"{peer_id} channel state {state}", seconds)
    return found


def wait_for_channel_close(rpc_client, peer_id, channel_id, seconds=60):
    found = {}

    def closed_onchain():
        channel = next((c for c in peer_channels(rpc_client, peer_id)
                        if c.get("channel_id") == channel_id), None)
        if channel and channel.get("state") == "ONCHAIN":
            found.update(channel)
            return True
        return False

    wait_for(closed_onchain, f"channel {channel_id} seen ONCHAIN", seconds)
    return {"state": found["state"], "funding_txid": found.get("funding_txid")}


def wait_synced(core, *daemons):
    target = core.call("getblockcount")
    wait_for(lambda: all(d.rpc.getinfo()["blockheight"] == target for d in daemons),
             f"CLN nodes sync to Core height {target}", 90)


def signature_items(tx):
    signatures = []
    for vin in tx.get("vin", []):
        for item in vin.get("txinwitness", []):
            try:
                raw = bytes.fromhex(item)
            except ValueError:
                continue
            if len(raw) >= 8 and raw[0] == 0x30:
                signatures.append({"input_txid": vin["txid"], "item": item,
                                   "sighash": raw[-1]})
    return signatures


def assert_forkid(tx, label):
    sigs = signature_items(tx)
    if not sigs or any(s["sighash"] != 0x41 for s in sigs):
        raise RuntimeError(f"{label} did not contain only ForkID-79 signatures: {sigs}")
    return sigs


def capture_input_prevouts(core, tx, evidence, label, confirmed_blocks):
    captured = []
    for index, vin in enumerate(tx.get("vin", [])):
        blockhash = confirmed_blocks.get(vin["txid"])
        params = [vin["txid"], False]
        if blockhash:
            params.append(blockhash)
        prev_hex = core.call("getrawtransaction", params)
        prev = core.call("decoderawtransaction", [prev_hex])
        output = prev["vout"][vin["vout"]]
        captured.append({
            "input_index": index,
            "outpoint": f"{vin['txid']}:{vin['vout']}",
            "previous_transaction": save_hex(evidence, f"{label}-input-{index}-prevtx", prev_hex),
            "previous_txid": prev["txid"], "previous_vout": output["n"],
            "amount": output["value"], "script_pubkey": output["scriptPubKey"]["hex"],
        })
    return captured


def tx_block(core, txid, sink, evidence, label):
    wait_for(lambda: txid in core.call("getrawmempool"), f"{label} in Core mempool", 30)
    blockhash = core.call("generatetoaddress", [1, sink])[0]
    block = core.call("getblock", [blockhash, 2])
    found = next((tx for tx in block["tx"] if tx["txid"] == txid), None)
    if not found:
        raise RuntimeError(f"{label} {txid} missing from mined block {blockhash}")
    return {"txid": txid, "blockhash": blockhash,
            "block": save_hex(evidence, f"{label}-block", core.call("getblock", [blockhash, False])),
            "transaction": found}


def fund_wallet(core, alice, sink, evidence):
    coinbase_blockhash = core.call("getblockhash", [1])
    block = core.call("getblock", [coinbase_blockhash, 2])
    coinbase = block["tx"][0]
    prev = coinbase["vout"][0]
    addr = rpc(alice.rpc, "newaddr")["bech32"]
    external = core.call("decodescript", ["0014" + "17" * 20])["address"]
    prevout = {"txid": coinbase["txid"], "vout": prev["n"],
               "scriptPubKey": prev["scriptPubKey"]["hex"], "amount": prev["value"]}
    unsigned = core.call("createrawtransaction", [
        [{"txid": prevout["txid"], "vout": prevout["vout"]}],
        {addr: 1.0, external: round(prevout["amount"] - 1.0001, 8)},
    ])
    signed = core.call("signrawtransactionwithkey", [unsigned, [FIXTURE_KEY], [prevout], "ALL|FORKID"])
    if not signed["complete"]:
        raise RuntimeError(f"Could not prepare synthetic wallet funding: {signed}")
    txid = core.call("sendrawtransaction", [signed["hex"]])
    blockhash = core.call("generatetoaddress", [1, sink])[0]
    wait_for(lambda: any(o["txid"] == txid and o["status"] == "confirmed"
                         for o in rpc(alice.rpc, "listfunds")["outputs"]),
             "Alice synthetic wallet funding", 60)
    return {"txid": txid, "wallet_address": addr,
            "spent_outpoint": f"{prevout['txid']}:{prevout['vout']}",
            "spent_prevout": {"amount": prev["value"],
                              "script_pubkey": prev["scriptPubKey"]["hex"]},
            "fixture_coinbase": {"txid": coinbase["txid"], "blockhash": coinbase_blockhash,
                                 "transaction": save_hex(evidence, "fixture-coinbase-h1", coinbase["hex"]),
                                 "block": save_hex(evidence, "fixture-coinbase-h1-block",
                                                   core.call("getblock", [coinbase_blockhash, False]))},
            "raw_hex": signed["hex"], "blockhash": blockhash,
            "block_raw": core.call("getblock", [blockhash, False])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lightningd", type=Path, required=True)
    parser.add_argument("--install-root", type=Path, required=True)
    parser.add_argument("--cln-sha256", default=CLN_PIN)
    parser.add_argument("--manifest", type=Path,
                        default=ROOT / "artifacts" / "candidate-02" / "files.sha256")
    parser.add_argument("--pyln-python", type=Path, default=Path(sys.executable))
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    require_namespace()
    for port in (CORE_RPC, *CLN_P2P.values()):
        require_free_port(port)
    if args.evidence.exists() or args.evidence.is_symlink():
        raise SystemExit(f"Evidence destination already exists: {args.evidence}")
    if args.evidence.parent.exists() or args.evidence.parent.is_symlink():
        raise SystemExit(f"Evidence directory must be fresh: {args.evidence.parent}")
    lightningd = args.lightningd.resolve(strict=True)
    install_root = args.install_root.resolve(strict=True)
    pyln_python = pyln_launcher(args.pyln_python)
    cln_hash = pin(lightningd, args.cln_sha256)
    runtime_hashes = verify_manifest(install_root, args.manifest, lightningd)
    daemon = ROOT / "build" / "core-31.1" / "bitcoind"
    cli = ROOT / "build" / "core-31.1" / "bitcoin-cli"
    fixture = ROOT / "build" / "fixtures" / "btg21-regtest-0-2056.dat"
    core_hash, cli_hash, fixture_hash = pin(daemon, CORE_PIN), pin(cli, CLI_PIN), pin(fixture, FIXTURE_PIN)

    args.evidence.parent.mkdir(parents=True, exist_ok=False)
    evidence = args.evidence.parent
    scratch = Path(__import__("tempfile").mkdtemp(prefix="btg-core-lightning-cln-pair."))
    core = Node("regtest-a", "regtest", scratch / "core", daemon, cli, scratch, loadblock=fixture)
    sink = None
    alice = bob = None
    confirmed_blocks = {}
    result = {"status": "RUNNING", "scratch": str(scratch), "runtime": {
        "lightningd_sha256": cln_hash, "core_sha256": core_hash, "bitcoin_cli_sha256": cli_hash,
        "fixture_sha256": fixture_hash, "runtime_manifest": runtime_hashes,
        "pyln_python": str(pyln_python),
        "lightningd_version": subprocess.run([str(lightningd), "--version"],
                                               capture_output=True, text=True, check=True).stdout.strip(),
    }, "watchtime_blocks": WATCHTIME, "events": {}}
    try:
        core.start()
        wait_for(lambda: core.call("getbestblockhash") == FIXTURE_TIP, "fixture tip H2056", 120)
        sink = core.call("decodescript", ["0014" + "18" * 20])["address"]
        core.call("generatetoaddress", [1, sink])
        if core.call("getblockcount") != 2057:
            raise RuntimeError("Core did not advance fixture chain to H2057")

        alice = CLN("alice", lightningd, scratch / "alice", core, CLN_P2P["alice"], scratch)
        bob = CLN("bob", lightningd, scratch / "bob", core, CLN_P2P["bob"], scratch)
        info_a, info_b = alice.start(), bob.start()
        if any(i["network"] != "btg-regtest" for i in (info_a, info_b)):
            raise RuntimeError("CLN peers did not select btg-regtest")
        wait_synced(core, alice, bob)
        funding = fund_wallet(core, alice, sink, evidence)
        funding["raw"] = save_hex(evidence, "wallet-funding", funding.pop("raw_hex"))
        funding["block"] = save_hex(evidence, "wallet-funding-block", funding.pop("block_raw"))
        confirmed_blocks[funding["txid"]] = funding["blockhash"]
        result["events"]["wallet_funding"] = funding

        peer_a = info_a["id"]
        peer_b = info_b["id"]
        connected = rpc(alice.rpc, "connect", {"id": peer_b, "host": f"127.0.0.1:{CLN_P2P['bob']}"})
        wait_for(lambda: any(p["id"] == peer_b for p in rpc(alice.rpc, "listpeers")["peers"]),
                 "explicit Alice-to-Bob loopback connection", 30)
        wait_for(lambda: any(p["id"] == peer_a for p in rpc(bob.rpc, "listpeers")["peers"]),
                 "Bob sees Alice peer", 30)
        result["events"]["peer_connection"] = {"alice": peer_a, "bob": peer_b,
                                               "endpoint": f"127.0.0.1:{CLN_P2P['bob']}",
                                               "connect": connected}

        opened = rpc(alice.rpc, "fundchannel", {
            "id": peer_b, "amount": 5_000_000, "announce": False,
            "channel_type": [12], "feerate": "2000perkb", "push_msat": "100000000msat",
        })
        open_tx = core.call("decoderawtransaction", [opened["tx"]])
        open_sigs = assert_forkid(open_tx, "initial channel funding")
        open_prevouts = capture_input_prevouts(core, open_tx, evidence, "initial-funding", confirmed_blocks)
        open_block = tx_block(core, opened["txid"], sink, evidence, "initial-funding")
        confirmed_blocks[opened["txid"]] = open_block["blockhash"]
        wait_synced(core, alice, bob)
        chan_a = wait_channel(alice.rpc, peer_b, "CHANNELD_NORMAL")
        chan_b = wait_channel(bob.rpc, peer_a, "CHANNELD_NORMAL")
        require_private_srk(chan_a, chan_b)
        result["events"]["initial_channel"] = {
            "channel_id": opened["channel_id"], "channel_type": opened["channel_type"],
            "private": chan_a["private"], "funding_txid": opened["txid"],
            "funding_outnum": opened["outnum"], "funding_tx": save_hex(evidence, "initial-funding", opened["tx"]),
            "forkid_signatures": open_sigs,
            "input_prevouts": open_prevouts,
            "confirmation": {k: v for k, v in open_block.items() if k != "transaction"},
            "alice_to_self_delay": chan_a.get("our_to_self_delay"),
        }
        if chan_a.get("our_to_self_delay") != WATCHTIME:
            raise RuntimeError(f"Channel CSV delay differs from test setting: {chan_a}")

        inv_ab = rpc(bob.rpc, "invoice", {"amount_msat": "1000000msat", "label": "pair-a-to-b",
                                             "description": "private pair lifecycle A to B"})
        pay_ab = rpc(alice.rpc, "pay", {"bolt11": inv_ab["bolt11"]})
        inv_ba = rpc(alice.rpc, "invoice", {"amount_msat": "1000000msat", "label": "pair-b-to-a",
                                               "description": "private pair lifecycle B to A"})
        pay_ba = rpc(bob.rpc, "pay", {"bolt11": inv_ba["bolt11"]})
        if pay_ab["status"] != "complete" or pay_ba["status"] != "complete":
            raise RuntimeError(f"Payment failed: {pay_ab} / {pay_ba}")
        result["events"]["payments"] = [
            {"direction": "alice-to-bob", "payment_hash": pay_ab["payment_hash"], "status": pay_ab["status"]},
            {"direction": "bob-to-alice", "payment_hash": pay_ba["payment_hash"], "status": pay_ba["status"]},
        ]

        mutual = rpc(alice.rpc, "close", {"id": opened["channel_id"], "unilateraltimeout": 0})
        if mutual["type"] != "mutual" or not mutual.get("txs"):
            raise RuntimeError(f"Expected cooperative mutual close: {mutual}")
        mutual_tx = core.call("decoderawtransaction", [mutual["txs"][0]])
        mutual_sigs = assert_forkid(mutual_tx, "cooperative close")
        mutual_prevouts = capture_input_prevouts(core, mutual_tx, evidence, "mutual-close", confirmed_blocks)
        mutual_confirm = tx_block(core, mutual["txids"][0], sink, evidence, "mutual-close")
        confirmed_blocks[mutual["txids"][0]] = mutual_confirm["blockhash"]
        mutual_state = wait_for_channel_close(alice.rpc, peer_b, opened["channel_id"])
        result["events"]["cooperative_close"] = {
            "txid": mutual["txids"][0], "tx": save_hex(evidence, "mutual-close", mutual["txs"][0]),
            "forkid_signatures": mutual_sigs,
            "input_prevouts": mutual_prevouts,
            "channel_state_after_confirmation": mutual_state,
            "confirmation": {k: v for k, v in mutual_confirm.items() if k != "transaction"},
        }

        reopened = rpc(alice.rpc, "fundchannel", {
            "id": peer_b, "amount": 5_000_000, "announce": False,
            "channel_type": [12], "feerate": "2000perkb", "push_msat": "100000000msat",
        })
        reopen_tx = core.call("decoderawtransaction", [reopened["tx"]])
        reopen_sigs = assert_forkid(reopen_tx, "reopened channel funding")
        reopen_prevouts = capture_input_prevouts(core, reopen_tx, evidence, "reopen-funding", confirmed_blocks)
        reopen_confirm = tx_block(core, reopened["txid"], sink, evidence, "reopen-funding")
        confirmed_blocks[reopened["txid"]] = reopen_confirm["blockhash"]
        wait_synced(core, alice, bob)
        live = wait_channel(alice.rpc, peer_b, "CHANNELD_NORMAL")
        require_private_srk(live, wait_channel(bob.rpc, peer_a, "CHANNELD_NORMAL"))
        result["events"]["reopened_channel"] = {
            "channel_id": reopened["channel_id"], "channel_type": reopened["channel_type"],
            "funding_txid": reopened["txid"], "funding_tx": save_hex(evidence, "reopen-funding", reopened["tx"]),
            "forkid_signatures": reopen_sigs,
            "input_prevouts": reopen_prevouts,
            "confirmation": {k: v for k, v in reopen_confirm.items() if k != "transaction"},
        }

        pre_restart_id = live["channel_id"]
        alice.stop()
        if alice.proc.returncode != 0:
            raise RuntimeError(f"Alice graceful restart stop exited {alice.proc.returncode}")
        alice.start()
        rpc(alice.rpc, "connect", {"id": peer_b, "host": f"127.0.0.1:{CLN_P2P['bob']}"})
        wait_for(lambda: any(p["id"] == peer_b for p in rpc(alice.rpc, "listpeers")["peers"]),
                 "restarted Alice reconnects to Bob", 45)
        wait_synced(core, alice, bob)
        restarted = rpc(alice.rpc, "getinfo")
        persisted = wait_channel(alice.rpc, peer_b, "CHANNELD_NORMAL", 60)
        require_private_srk(persisted)
        if persisted["channel_id"] != pre_restart_id:
            raise RuntimeError("Channel identity did not persist across graceful restart")
        result["events"]["restart_reconnect"] = {
            "alice_getinfo": restarted, "persisted_channel_id": persisted["channel_id"],
            "funding_txid": persisted["funding_txid"], "state": persisted["state"],
        }

        inv = rpc(bob.rpc, "invoice", {"amount_msat": "1000000msat", "label": "pair-after-restart",
                                         "description": "private pair lifecycle after restart"})
        paid = rpc(alice.rpc, "pay", {"bolt11": inv["bolt11"]})
        if paid["status"] != "complete":
            raise RuntimeError(f"Payment after restart failed: {paid}")
        result["events"]["payments"].append({"direction": "alice-to-bob-after-restart",
                                               "payment_hash": paid["payment_hash"], "status": paid["status"]})

        bob.stop()
        if bob.proc.returncode != 0:
            raise RuntimeError(f"Bob graceful offline stop exited {bob.proc.returncode}")
        unilateral = rpc(alice.rpc, "close", {"id": reopened["channel_id"], "unilateraltimeout": 1})
        if unilateral["type"] != "unilateral" or not unilateral.get("txs"):
            raise RuntimeError(f"Expected unilateral force-close after peer timeout: {unilateral}")
        close_tx = core.call("decoderawtransaction", [unilateral["txs"][0]])
        close_sigs = assert_forkid(close_tx, "force-close commitment")
        close_prevouts = capture_input_prevouts(core, close_tx, evidence, "force-close", confirmed_blocks)
        close_id = unilateral["txids"][0]
        close_confirm = tx_block(core, close_id, sink, evidence, "force-close")
        confirmed_blocks[close_id] = close_confirm["blockhash"]
        close_height = core.call("getblockheader", [close_confirm["blockhash"], True])["height"]
        delayed = [v for v in close_tx["vout"]
                   if v["scriptPubKey"].get("type") == "witness_v0_scripthash" and v["value"] > 0]
        if len(delayed) != 1:
            raise RuntimeError(f"Could not identify unique delayed to-local output: {delayed}")
        delayed_vout = delayed[0]["n"]
        result["events"]["force_close"] = {
            "txid": close_id, "tx": save_hex(evidence, "force-close", unilateral["txs"][0]),
            "forkid_signatures": close_sigs, "delayed_output": delayed[0],
            "input_prevouts": close_prevouts,
            "confirmation": {k: v for k, v in close_confirm.items() if k != "transaction"},
        }

        sweep_id = None
        sweep_tx = None
        sweep_seen_height = None
        mined = []
        for height in range(1, 13):
            core.call("generatetoaddress", [1, sink])
            mined_height = core.call("getblockcount")
            mined.append(mined_height)
            wait_for(lambda: alice.rpc.getinfo()["blockheight"] == core.call("getblockcount"),
                     f"Alice follows CSV block {mined_height}", 20)
            for txid in core.call("getrawmempool"):
                try:
                    candidate = core.call("getrawtransaction", [txid, True])
                except Exception:
                    continue
                if any(v["txid"] == close_id and v["vout"] == delayed_vout for v in candidate["vin"]):
                    sweep_id, sweep_tx = txid, candidate
                    sweep_seen_height = mined_height
                    break
            if sweep_id:
                break
        if not sweep_id:
            raise RuntimeError(f"No CSV sweep appeared within 12 blocks: {mined}")
        sweep_sigs = assert_forkid(sweep_tx, "CSV sweep")
        csv_sequence = sweep_tx["vin"][0]["sequence"]
        if csv_sequence != WATCHTIME:
            raise RuntimeError(f"CSV sweep sequence {csv_sequence} differs from watchtime {WATCHTIME}")
        sweep_prevouts = capture_input_prevouts(core, sweep_tx, evidence, "csv-sweep", confirmed_blocks)
        sweep_hex = core.call("getrawtransaction", [sweep_id, False])
        sweep_confirm = tx_block(core, sweep_id, sink, evidence, "csv-sweep")
        funds_after = rpc(alice.rpc, "listfunds")
        result["events"]["csv_sweep"] = {
            "watchtime_blocks": WATCHTIME, "mined_heights_after_close": mined,
            "force_close_confirmation_height": close_height,
            "mempool_observed_height": sweep_seen_height,
            "mempool_next_block_height": sweep_seen_height + 1,
            "input_relative_locktime_blocks": csv_sequence,
            "relative_locktime_maturity_height": close_height + csv_sequence,
            "spent_outpoint": f"{close_id}:{delayed_vout}", "txid": sweep_id,
            "tx": save_hex(evidence, "csv-sweep", sweep_hex), "forkid_signatures": sweep_sigs,
            "input_prevouts": sweep_prevouts,
            "confirmation": {k: v for k, v in sweep_confirm.items() if k != "transaction"},
            "wallet_outputs_after_sweep": funds_after["outputs"],
        }

        result["status"] = "PASS"
        result["core_height_final"] = core.call("getblockcount")
        result["exits"] = {"alice": 0, "bob": 0, "core": 0}
    finally:
        if bob:
            bob.stop()
        if alice:
            alice.stop()
        core.stop()
    if alice.proc and alice.proc.returncode != 0:
        result["exits"]["alice"] = alice.proc.returncode
        raise RuntimeError(f"Alice exited {alice.proc.returncode}")
    if bob.proc and bob.proc.returncode != 0:
        result["exits"]["bob"] = bob.proc.returncode
        raise RuntimeError(f"Bob exited {bob.proc.returncode}")
    if core.proc and core.proc.returncode != 0:
        result["exits"]["core"] = core.proc.returncode
        raise RuntimeError(f"Core exited {core.proc.returncode}")
    if (core.datadir / "regtest" / ".cookie").exists():
        raise RuntimeError("Core left an RPC cookie after shutdown")
    args.evidence.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"PASS: two BTG CLN nodes, channel {result['events']['reopened_channel']['channel_id']}, "
          f"sweep {result['events']['csv_sweep']['txid']}")


if __name__ == "__main__":
    main()
