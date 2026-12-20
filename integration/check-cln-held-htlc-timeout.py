#!/usr/bin/env python3
"""Hold one irrevocable private-channel HTLC, then prove its timeout and CSV return."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("cln_pair", HERE / "check-cln-pair.py")
pair = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pair)

Node = pair.Node
wait_for = pair.wait_for
rpc = pair.rpc
pin = pair.pin
verify_manifest = pair.verify_manifest
save_hex = pair.save_hex
capture_input_prevouts = pair.capture_input_prevouts
tx_block = pair.tx_block
assert_forkid = pair.assert_forkid
fund_wallet = pair.fund_wallet
peer_channels = pair.peer_channels
require_namespace = pair.require_namespace
require_free_port = pair.require_free_port

ROOT = pair.ROOT
WATCHTIME = 3
HTLC_AMOUNT = "50000000msat"
HTLC_DELAY = 12
HOLD_SECONDS = 3600
HOLD_PLUGIN_SHA256 = "d36033c08224af65160ac5a2f260cf6fa5042d7a29ac4180404c47004b83b439"


def wait_log(path, pattern, seconds=45):
    deadline = time.monotonic() + seconds
    regex = re.compile(pattern)
    while time.monotonic() < deadline:
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            content = ""
        for line in content.splitlines():
            if regex.search(line):
                return line
        time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for {pattern!r} in {path}")


class HeldCLN(pair.CLN):
    def __init__(self, *args, plugin=None, hold_seconds=HOLD_SECONDS, **kwargs):
        super().__init__(*args, **kwargs)
        self.plugin = plugin
        self.hold_seconds = hold_seconds

    def start(self):
        args = [
            str(self.lightningd), "--developer", "--dev-bitcoind-poll=1",
            "--network=btg-regtest", f"--lightning-dir={self.lightning_dir}",
            f"--bind-addr=127.0.0.1:{self.port}", "--disable-dns",
            f"--bitcoin-cli={self.core.cli}", f"--bitcoin-datadir={self.core.datadir}",
            "--bitcoin-rpcconnect=127.0.0.1", f"--bitcoin-rpcport={self.core.rpcport}",
            f"--watchtime-blocks={WATCHTIME}", "--funding-confirms=1",
        ]
        if self.plugin:
            args.extend([f"--plugin={self.plugin}", f"--hold-time={self.hold_seconds}",
                         "--hold-result=continue"])
        env = os.environ.copy()
        env["PATH"] = f"{Path(sys.executable).parent}:/usr/local/bin:/usr/bin:/bin"
        self.log = (self.scratch / f"{self.name}.log").open("ab")
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=self.log,
                                     stderr=subprocess.STDOUT, env=env)
        return pair.wait_rpc(self.rpc, self.proc, self.name)


def stop_held_peer(peer):
    """Stop a node whose Python hook is deliberately sleeping."""
    proc = peer.proc
    if not proc or proc.poll() is not None:
        return proc.returncode if proc else None
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    if peer.log and not peer.log.closed:
        peer.log.close()
    return proc.returncode


def signature_witnesses(tx):
    out = []
    for vin_index, vin in enumerate(tx.get("vin", [])):
        for item_index, item in enumerate(vin.get("txinwitness", [])):
            try:
                raw = bytes.fromhex(item)
            except ValueError:
                continue
            if len(raw) >= 8 and raw[0] == 0x30:
                out.append({"input_index": vin_index, "witness_item": item_index,
                            "sighash": raw[-1], "signature": item})
    return out


def find_htlc_timeout(core, commitment_txid, expiry):
    found = []
    for txid in core.call("getrawmempool"):
        try:
            tx = core.call("getrawtransaction", [txid, True])
        except Exception:
            continue
        if tx.get("locktime") != expiry:
            continue
        if any(vin.get("txid") == commitment_txid for vin in tx.get("vin", [])):
            found.append(tx)
    if len(found) > 1:
        raise RuntimeError(f"Multiple HTLC timeout candidates spend commitment {commitment_txid}: {found}")
    return found[0] if found else None


def find_spender(core, txid, vout):
    for spender_id in core.call("getrawmempool"):
        try:
            tx = core.call("getrawtransaction", [spender_id, True])
        except Exception:
            continue
        if any(vin.get("txid") == txid and vin.get("vout") == vout for vin in tx.get("vin", [])):
            return tx
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lightningd", type=Path, required=True)
    parser.add_argument("--install-root", type=Path, required=True)
    parser.add_argument("--cln-sha256", default=pair.CLN_PIN)
    parser.add_argument("--manifest", type=Path,
                        default=ROOT / "artifacts" / "candidate-02" / "files.sha256")
    parser.add_argument("--pyln-python", type=Path, default=Path(sys.executable))
    parser.add_argument("--hold-plugin", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()

    pair.require_namespace()
    for port in (pair.CORE_RPC, *pair.CLN_P2P.values()):
        require_free_port(port)
    if args.evidence.exists() or args.evidence.is_symlink():
        raise SystemExit(f"Evidence destination already exists: {args.evidence}")
    if args.evidence.parent.exists() or args.evidence.parent.is_symlink():
        raise SystemExit(f"Evidence directory must be fresh: {args.evidence.parent}")

    lightningd = args.lightningd.resolve(strict=True)
    install_root = args.install_root.resolve(strict=True)
    pyln_python = pair.pyln_launcher(args.pyln_python)
    hold_plugin = args.hold_plugin.resolve(strict=True)
    cln_hash = pin(lightningd, args.cln_sha256)
    plugin_hash = pin(hold_plugin, HOLD_PLUGIN_SHA256)
    runtime_hashes = verify_manifest(install_root, args.manifest, lightningd)
    daemon = ROOT / "build" / "core-31.1" / "bitcoind"
    cli = ROOT / "build" / "core-31.1" / "bitcoin-cli"
    fixture = ROOT / "build" / "fixtures" / "btg21-regtest-0-2056.dat"
    core_hash = pin(daemon, pair.CORE_PIN)
    cli_hash = pin(cli, pair.CLI_PIN)
    fixture_hash = pin(fixture, pair.FIXTURE_PIN)

    args.evidence.parent.mkdir(parents=True, exist_ok=False)
    evidence = args.evidence.parent
    scratch = Path(__import__("tempfile").mkdtemp(prefix="btg-core-lightning-htlc-timeout."))
    core = Node("regtest-a", "regtest", scratch / "core", daemon, cli, scratch, loadblock=fixture)
    alice = bob = None
    confirmed_blocks = {}
    result = {"status": "RUNNING", "scratch": str(scratch), "runtime": {
        "lightningd_sha256": cln_hash, "core_sha256": core_hash,
        "bitcoin_cli_sha256": cli_hash, "fixture_sha256": fixture_hash,
        "runtime_manifest": runtime_hashes,
        "pyln_python": str(pyln_python), "hold_plugin": str(hold_plugin),
        "hold_plugin_sha256": plugin_hash,
        "lightningd_version": subprocess.run([str(lightningd), "--version"],
                                               capture_output=True, text=True, check=True).stdout.strip(),
    }, "watchtime_blocks": WATCHTIME, "htlc_route_delay": HTLC_DELAY, "events": {}}

    try:
        core.start()
        wait_for(lambda: core.call("getbestblockhash") == pair.FIXTURE_TIP, "fixture tip H2056", 120)
        sink = core.call("decodescript", ["0014" + "18" * 20])["address"]
        core.call("generatetoaddress", [1, sink])
        if core.call("getblockcount") != 2057:
            raise RuntimeError("Core did not advance fixture chain to H2057")

        alice = pair.CLN("alice", lightningd, scratch / "alice", core, pair.CLN_P2P["alice"], scratch)
        bob = HeldCLN("bob", lightningd, scratch / "bob", core, pair.CLN_P2P["bob"], scratch,
                      plugin=hold_plugin)
        info_a, info_b = alice.start(), bob.start()
        if info_a["network"] != "btg-regtest" or info_b["network"] != "btg-regtest":
            raise RuntimeError("CLN pair did not select btg-regtest")
        pair.wait_synced(core, alice, bob)

        wallet_funding = fund_wallet(core, alice, sink, evidence)
        wallet_funding["raw"] = save_hex(evidence, "wallet-funding", wallet_funding.pop("raw_hex"))
        wallet_funding["block"] = save_hex(evidence, "wallet-funding-block", wallet_funding.pop("block_raw"))
        confirmed_blocks[wallet_funding["txid"]] = wallet_funding["blockhash"]
        result["events"]["wallet_funding"] = wallet_funding

        peer_a, peer_b = info_a["id"], info_b["id"]
        rpc(alice.rpc, "connect", {"id": peer_b, "host": f"127.0.0.1:{pair.CLN_P2P['bob']}"})
        wait_for(lambda: any(p["id"] == peer_b for p in rpc(alice.rpc, "listpeers")["peers"]),
                 "Alice connects to Bob on loopback", 30)
        wait_for(lambda: any(p["id"] == peer_a for p in rpc(bob.rpc, "listpeers")["peers"]),
                 "Bob sees Alice", 30)

        opened = rpc(alice.rpc, "fundchannel", {
            "id": peer_b, "amount": 5_000_000, "announce": False,
            "channel_type": [12], "feerate": "2000perkb", "push_msat": "100000000msat",
        })
        opening_tx = core.call("decoderawtransaction", [opened["tx"]])
        opening_signatures = assert_forkid(opening_tx, "private SRK channel funding")
        opening_prevouts = capture_input_prevouts(core, opening_tx, evidence, "channel-funding", confirmed_blocks)
        opening_confirm = tx_block(core, opened["txid"], sink, evidence, "channel-funding")
        confirmed_blocks[opened["txid"]] = opening_confirm["blockhash"]
        pair.wait_synced(core, alice, bob)
        channel = pair.wait_channel(alice.rpc, peer_b, "CHANNELD_NORMAL")
        bob_channel = pair.wait_channel(bob.rpc, peer_a, "CHANNELD_NORMAL")
        pair.require_private_srk(channel, bob_channel)
        if channel.get("our_to_self_delay") != WATCHTIME:
            raise RuntimeError(f"Channel CSV delay differs from test setting: {channel}")
        result["events"]["channel"] = {
            "channel_id": opened["channel_id"], "channel_type": opened["channel_type"],
            "private": channel["private"], "funding_txid": opened["txid"],
            "funding_outnum": opened["outnum"],
            "funding_tx": save_hex(evidence, "channel-funding", opened["tx"]),
            "forkid_signatures": opening_signatures, "input_prevouts": opening_prevouts,
            "confirmation": {k: v for k, v in opening_confirm.items() if k != "transaction"},
            "short_channel_id": channel["short_channel_id"], "to_self_delay": WATCHTIME,
        }

        invoice = rpc(bob.rpc, "invoice", {"amount_msat": HTLC_AMOUNT,
                                                "label": "held-timeout",
                                                "description": "synthetic committed HTLC timeout"})
        amount_msat = int(HTLC_AMOUNT.removesuffix("msat"))
        route = [{"id": peer_b, "channel": channel["short_channel_id"],
                  "amount_msat": amount_msat, "delay": HTLC_DELAY}]
        sent = rpc(alice.rpc, "sendpay", {"route": route,
                                           "payment_hash": invoice["payment_hash"],
                                           "payment_secret": invoice["payment_secret"]})
        held_log = wait_log(bob.scratch / "bob.log",
                            rf"Holding onto an incoming htlc for {HOLD_SECONDS} seconds", 45)
        alice_htlc = next((h for h in rpc(alice.rpc, "listhtlcs")["htlcs"]
                           if h.get("payment_hash") == invoice["payment_hash"]), None)
        bob_htlc = next((h for h in rpc(bob.rpc, "listhtlcs")["htlcs"]
                         if h.get("payment_hash") == invoice["payment_hash"]), None)
        if not alice_htlc or not bob_htlc or alice_htlc.get("direction") != "out" or bob_htlc.get("direction") != "in":
            raise RuntimeError(f"Held HTLC not present at both peers: {alice_htlc} / {bob_htlc}")
        expiry = alice_htlc["expiry"]
        pre_close_height = core.call("getblockcount")
        if expiry <= pre_close_height + 3:
            raise RuntimeError(f"HTLC expiry {expiry} too close to current height {pre_close_height}")
        result["events"]["held_htlc"] = {
            "payment_hash": invoice["payment_hash"], "amount_msat": amount_msat,
            "route": route, "invoice_status_before_close": invoice.get("status"),
            "sendpay": sent, "expiry_height": expiry,
            "height_when_held": pre_close_height, "recipient_plugin_log": held_log,
            "alice_htlc": alice_htlc, "bob_htlc": bob_htlc,
            "recipient_htlc_status": next((h.get("status") for c in peer_channels(bob.rpc, peer_a)
                                             for h in c.get("htlcs", [])
                                             if h.get("payment_hash") == invoice["payment_hash"]), None),
        }
        if not result["events"]["held_htlc"]["recipient_htlc_status"]:
            raise RuntimeError("Recipient did not report the HTLC waiting on the accepted hook")

        bob_exit = stop_held_peer(bob)
        result["events"]["recipient_stop"] = {"returncode": bob_exit, "method": "SIGTERM while hook sleeping"}
        disconnect_log = wait_log(alice.scratch / "alice.log", "Peer connection lost", 30)
        result["events"]["recipient_stop"]["alice_disconnect_log"] = disconnect_log
        close_result = rpc(alice.rpc, "close", {"id": opened["channel_id"], "unilateraltimeout": 1})
        if close_result["type"] != "unilateral" or not close_result.get("txs"):
            raise RuntimeError(f"Expected payer unilateral commitment: {close_result}")
        commitment_raw = close_result["txs"][0]
        commitment_tx = core.call("decoderawtransaction", [commitment_raw])
        commitment_sigs = assert_forkid(commitment_tx, "payer commitment")
        commitment_prevouts = capture_input_prevouts(core, commitment_tx, evidence,
                                                     "payer-commitment", confirmed_blocks)
        commitment_id = close_result["txids"][0]
        commitment_confirm = tx_block(core, commitment_id, sink, evidence, "payer-commitment")
        confirmed_blocks[commitment_id] = commitment_confirm["blockhash"]
        commitment_height = core.call("getblockheader", [commitment_confirm["blockhash"], True])["height"]
        if not any(vin["txid"] == opened["txid"] and vin["vout"] == opened["outnum"]
                   for vin in commitment_tx["vin"]):
            raise RuntimeError("Payer commitment did not spend the channel funding outpoint")
        result["events"]["payer_commitment"] = {
            "txid": commitment_id, "tx": save_hex(evidence, "payer-commitment", commitment_raw),
            "funding_outpoint": f"{opened['txid']}:{opened['outnum']}",
            "forkid_signatures": commitment_sigs, "input_prevouts": commitment_prevouts,
            "confirmation": {k: v for k, v in commitment_confirm.items() if k != "transaction"},
            "confirmation_height": commitment_height,
            "commitment_outputs": commitment_tx["vout"],
        }

        while core.call("getblockcount") < expiry:
            core.call("generatetoaddress", [1, sink])
            pair.wait_synced(core, alice)
        timeout_tx = None
        for _ in range(30):
            timeout_tx = find_htlc_timeout(core, commitment_id, expiry)
            if timeout_tx:
                break
            time.sleep(0.25)
        if not timeout_tx:
            raise RuntimeError(f"No HTLC-timeout spend of payer commitment at expiry {expiry}")
        timeout_raw = core.call("getrawtransaction", [timeout_tx["txid"], False])
        timeout_sigs = signature_witnesses(timeout_tx)
        if len(timeout_sigs) != 2 or any(s["sighash"] != 0x41 for s in timeout_sigs):
            raise RuntimeError(f"HTLC-timeout did not have two ForkID signatures: {timeout_sigs}")
        if timeout_tx["locktime"] != expiry or timeout_tx["vin"][0]["sequence"] == 0xFFFFFFFF:
            raise RuntimeError(f"HTLC-timeout locktime/sequence unexpected: {timeout_tx}")
        witness = timeout_tx["vin"][0].get("txinwitness", [])
        if any(len(bytes.fromhex(item)) == 32 for item in witness if item):
            raise RuntimeError("HTLC-timeout witness unexpectedly includes a preimage")
        timeout_prevouts = capture_input_prevouts(core, timeout_tx, evidence,
                                                  "htlc-timeout", confirmed_blocks)
        if not timeout_tx["vin"] or timeout_tx["vin"][0]["txid"] != commitment_id:
            raise RuntimeError("HTLC-timeout did not spend the payer commitment")
        timeout_outs = [v for v in timeout_tx["vout"]
                        if v["value"] > 0 and v["scriptPubKey"].get("type") == "witness_v0_scripthash"]
        if len(timeout_outs) != 1:
            raise RuntimeError(f"Expected one delayed return output from HTLC-timeout: {timeout_outs}")
        timeout_outnum = timeout_outs[0]["n"]
        result["events"]["htlc_timeout"] = {
            "txid": timeout_tx["txid"], "tx": save_hex(evidence, "htlc-timeout", timeout_raw),
            "htlc_expiry_height": expiry, "observed_core_height": core.call("getblockcount"),
            "locktime": timeout_tx["locktime"], "sequence": timeout_tx["vin"][0]["sequence"],
            "input_outpoint": f"{commitment_id}:{timeout_tx['vin'][0]['vout']}",
            "two_signature_witness": timeout_sigs, "witness_items": witness,
            "delayed_return_output": timeout_outs[0], "input_prevouts": timeout_prevouts,
        }
        timeout_confirm = tx_block(core, timeout_tx["txid"], sink, evidence, "htlc-timeout")
        confirmed_blocks[timeout_tx["txid"]] = timeout_confirm["blockhash"]
        timeout_confirm_height = core.call("getblockheader", [timeout_confirm["blockhash"], True])["height"]
        result["events"]["htlc_timeout"]["confirmation"] = {
            k: v for k, v in timeout_confirm.items() if k != "transaction"}
        result["events"]["htlc_timeout"]["confirmation_height"] = timeout_confirm_height

        sweep = None
        sweep_seen_height = None
        mined_heights = []
        for _ in range(12):
            core.call("generatetoaddress", [1, sink])
            sweep_seen_height = core.call("getblockcount")
            mined_heights.append(sweep_seen_height)
            pair.wait_synced(core, alice)
            sweep = find_spender(core, timeout_tx["txid"], timeout_outnum)
            if sweep:
                break
        if not sweep:
            raise RuntimeError(f"No CSV sweep of HTLC-timeout return output within 12 blocks: {mined_heights}")
        sweep_sigs = assert_forkid(sweep, "CSV return sweep")
        sequence = sweep["vin"][0]["sequence"]
        if sequence != WATCHTIME or sweep["locktime"] != 0:
            raise RuntimeError(f"CSV return sweep sequence/locktime unexpected: {sweep['vin'][0]} / {sweep['locktime']}")
        sweep_prevouts = capture_input_prevouts(core, sweep, evidence, "csv-return-sweep", confirmed_blocks)
        sweep_raw = core.call("getrawtransaction", [sweep["txid"], False])
        sweep_confirm = tx_block(core, sweep["txid"], sink, evidence, "csv-return-sweep")
        wait_for(lambda: rpc(alice.rpc, "getinfo")["blockheight"] == core.call("getblockcount"),
                 "Alice follows confirmed CSV return sweep", 30)
        result["events"]["csv_return_sweep"] = {
            "txid": sweep["txid"], "tx": save_hex(evidence, "csv-return-sweep", sweep_raw),
            "spent_outpoint": f"{timeout_tx['txid']}:{timeout_outnum}",
            "watchtime_blocks": WATCHTIME, "input_sequence_blocks": sequence,
            "htlc_timeout_confirmation_height": timeout_confirm_height,
            "mempool_observed_height": sweep_seen_height,
            "mempool_next_block_height": sweep_seen_height + 1,
            "relative_locktime_maturity_height": timeout_confirm_height + sequence,
            "forkid_signatures": sweep_sigs, "input_prevouts": sweep_prevouts,
            "mined_heights_after_timeout": mined_heights,
            "confirmation": {k: v for k, v in sweep_confirm.items() if k != "transaction"},
        }

        try:
            payment_failure = rpc(alice.rpc, "waitsendpay", {"payment_hash": invoice["payment_hash"],
                                                              "timeout": 5})
        except Exception as exc:
            payment_failure = {"rpc_error": str(exc)}
        result["events"]["payer_payment_after_timeout"] = payment_failure
        result["status"] = "PASS"
        result["core_height_final"] = core.call("getblockcount")
    finally:
        if bob:
            stop_held_peer(bob)
        if alice:
            alice.stop()
        core.stop()

    result["exits"] = {
        "alice": alice.proc.returncode if alice and alice.proc else None,
        "bob": bob.proc.returncode if bob and bob.proc else None,
        "core": core.proc.returncode if core.proc else None,
    }
    if (result["exits"]["alice"] != 0 or result["exits"]["core"] != 0
            or result["exits"]["bob"] not in (0, -15)):
        raise RuntimeError(f"Unexpected process exit codes: {result['exits']}")
    if (core.datadir / "regtest" / ".cookie").exists():
        raise RuntimeError("Core left an RPC cookie after shutdown")
    args.evidence.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"PASS: held HTLC {invoice['payment_hash']} timed out in {result['events']['htlc_timeout']['txid']} "
          f"and swept by {result['events']['csv_return_sweep']['txid']}")


if __name__ == "__main__":
    main()
