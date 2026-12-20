"""Isolate static backup recovery from the HTLC success case."""
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile

if not __debug__:
    raise SystemExit("Qualification requires Python assertions. Disable -O and PYTHONOPTIMIZE.")


root = Path(__file__).resolve().parents[1]
pair = runpy.run_path(str(root / "integration/check-cln-pair.py"))
Node, CLN = pair["Node"], pair["CLN"]
wait_for, wait_synced, tx_block = (pair[k] for k in ("wait_for", "wait_synced", "tx_block"))
install, manifest, evidence = map(Path, sys.argv[1:])
pair["require_namespace"]()
runtime = pair["verify_manifest"](install, manifest)
evidence.mkdir()
scratch = Path(tempfile.mkdtemp(prefix="btg-core-lightning-native-scb."))
print(scratch, flush=True)
daemon = root / "build/core-31.1/bitcoind"
cli = root / "build/core-31.1/bitcoin-cli"
fixture = root / "build/fixtures/btg21-regtest-0-2056.dat"
pins = {key: pair["pin"](path, pair[key]) for key, path in
        (("CORE_PIN", daemon), ("CLI_PIN", cli), ("FIXTURE_PIN", fixture))}
core = Node("regtest-a", "regtest", scratch / "core", daemon, cli, scratch, loadblock=fixture)
lightningd = install / "usr/local/bin/lightningd"
alice, bob, restored = [CLN(name, lightningd, scratch / name, core, port, scratch)
                        for name, port in (("alice", 29910), ("bob", 29911), ("restored", 29912))]
try:
    core.start()
    wait_for(lambda: core.call("getbestblockhash") == pair["FIXTURE_TIP"], "fixture", 120)
    assert not core.call("getpeerinfo")
    sink = core.call("decodescript", ["0014" + "18" * 20])["address"]
    core.call("generatetoaddress", [1, sink])
    aid, bid = alice.start()["id"], bob.start()["id"]
    assert aid != bid
    wait_synced(core, alice, bob)
    wallet_funding = pair["fund_wallet"](core, alice, sink, evidence)
    wallet_funding["raw"] = pair["save_hex"](evidence, "wallet-funding", wallet_funding.pop("raw_hex"))
    wallet_funding["block"] = pair["save_hex"](evidence, "wallet-funding-block", wallet_funding.pop("block_raw"))
    alice.rpc.connect(bid, "127.0.0.1", bob.port)
    funding = alice.rpc.call("fundchannel", {"id": bid, "amount": 5_000_000, "announce": False,
                                            "channel_type": [12], "push_msat": "100000000msat",
                                            "feerate": "2000perkb"})
    funded = tx_block(core, funding["txid"], sink, evidence, "funding")
    opened = pair["wait_channel"](bob.rpc, aid, "CHANNELD_NORMAL")
    assert opened["private"] and opened["channel_type"]["bits"] == [12, 46]
    backup = bob.rpc.staticbackup()["scb"]
    assert len(backup) == 1
    old = bob.lightning_dir / "btg-regtest"
    new = restored.lightning_dir / "btg-regtest"
    bob.stop()
    assert bob.proc.returncode == 0
    new.mkdir(parents=True)
    shutil.copyfile(old / "hsm_secret", new / "hsm_secret")
    (new / "hsm_secret").chmod(0o400)
    assert sorted(path.name for path in new.iterdir()) == ["hsm_secret"]
    restored_id = restored.start()["id"]
    assert restored_id == bid
    wait_synced(core, alice, restored)
    stubs = restored.rpc.recoverchannel(backup)["stubs"]
    assert stubs == [funding["channel_id"]]
    restored.rpc.connect(aid, "127.0.0.1", alice.port)

    def peer_commitment():
        for txid in core.call("getrawmempool"):
            tx = core.call("getrawtransaction", [txid, True])
            if any(v["txid"] == funding["txid"] and v["vout"] == funding["outnum"] for v in tx["vin"]):
                return tx
        return None

    wait_for(peer_commitment, "peer commitment triggered by native backup", 45)
    close = tx_block(core, peer_commitment()["txid"], sink, evidence, "peer-commitment")
    wait_synced(core, alice, restored)

    def recovered_output():
        return next((o for o in restored.rpc.listfunds()["outputs"]
                     if o["txid"] == close["txid"] and o["status"] == "confirmed"), None)

    wait_for(recovered_output, "recovered direct to-remote output", 45)
    wallet = recovered_output()
    # CLN applies a one-block wallet lock to the recovered output.
    core.call("generatetoaddress", [1, sink])
    wait_synced(core, alice, restored)
    utxo = f"{wallet['txid']}:{wallet['output']}"
    withdrawal = restored.rpc.withdraw(sink, "all", feerate="2000perkb", utxos=[utxo])
    sweep = tx_block(core, withdrawal["txid"], sink, evidence, "recovered-withdrawal")
    for label, event in (("funding", funded), ("peer-commitment", close), ("recovered-withdrawal", sweep)):
        tx = event.pop("transaction")
        event["transaction"] = pair["save_hex"](evidence, label, tx["hex"])
finally:
    try:
        for node in (restored, bob, alice):
            node.stop()
    finally:
        core.stop()
exits = {n.name: n.proc.returncode for n in (alice, bob, restored)}
exits["core"] = core.proc.returncode
assert all(code == 0 for code in exits.values())
result = {"status": "PASS", "scratch": str(scratch), "network": "btg-regtest",
          "pins": pins, "runtime": runtime, "exits": exits, "node_id": bid,
          "static_backup_sha256": hashlib.sha256(bytes.fromhex(backup[0])).hexdigest(),
          "wallet_funding": wallet_funding, "recovered_stub": stubs[0],
          "funding": funded, "peer_commitment": close,
          "recovered_output": wallet, "recovered_withdrawal": sweep}
(evidence / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
print("PASS", stubs[0], sweep["txid"])
