#!/usr/bin/env python3
"""Isolated BTG-regtest HTLC and CLN static recovery qualification."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import time

LIGHTNINGD_SHA256 = "9a67604a53476e09014474aab797bd50337e90ff0386831c7ec31003332fea0d"
BITCOIND_SHA256 = "65a606a77ff19db61ca0eb49e4923b9b3f2d803d89ead06457f770da0db003f0"
BITCOIN_CLI_SHA256 = "292b60a7a63fcb93fa0a8a92f632894be44486bfcc769ea230ba349f12aa3881"
FIXTURE_SHA256 = "4e0c4165cf373315e25fb2b8ab015070eeced2a4be884e74b7598d932b94f8e0"
PREIMAGE = "00" * 31 + "01"
FIXTURE_KEY = "cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def wait_for(predicate, description, timeout=180, interval=0.25):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except Exception as e:
            last = repr(e)
        time.sleep(interval)
    raise TimeoutError(f"timeout waiting for {description}; last={last!r}")


def require_loopback_namespace():
    links = json.loads(__import__("subprocess").check_output(["/usr/sbin/ip", "-j", "link"]))
    routes4 = __import__("subprocess").check_output(
        ["/usr/sbin/ip", "-4", "route", "show"], text=True).strip()
    routes6 = __import__("subprocess").check_output(
        ["/usr/sbin/ip", "-6", "route", "show"], text=True).strip()
    if [link["ifname"] for link in links] != ["lo"] or routes4 or routes6:
        raise RuntimeError("Run in a private network namespace with only loopback and no routes")
    __import__("subprocess").run(["/usr/sbin/ip", "link", "set", "lo", "up"], check=True)


def tx_confirmations(bitcoind, txid):
    tx = bitcoind.rpc.getrawtransaction(txid, True)
    if tx.get("confirmations", 0) < 1:
        return None
    blockhash = tx["blockhash"]
    header = bitcoind.rpc.getblockheader(blockhash, True)
    return {
        "txid": txid,
        "confirmations": tx["confirmations"],
        "blockhash": blockhash,
        "blockheight": header["height"],
        "blocktime": header["time"],
        "raw": bitcoind.rpc.getrawtransaction(txid, False),
    }


def transaction_prevouts(bitcoind, rawtx):
    decoded = bitcoind.rpc.decoderawtransaction(rawtx, True)
    prevouts = []
    for vin in decoded["vin"]:
        if "coinbase" in vin:
            continue
        previous = bitcoind.rpc.getrawtransaction(vin["txid"], False)
        previous_decoded = bitcoind.rpc.decoderawtransaction(previous, True)
        prevouts.append({
            "txid": vin["txid"],
            "vout": vin["vout"],
            "raw_previous_tx": previous,
            "previous_txid_checked": previous_decoded["txid"],
            "output": previous_decoded["vout"][vin["vout"]],
        })
    return prevouts


def fund_cln_wallet(core, payer, evidence):
    address = payer.rpc.newaddr("bech32")["bech32"]
    coinbase_blockhash = core.rpc.getblockhash(1)
    coinbase = core.rpc.getblock(coinbase_blockhash, 2)["tx"][0]
    prev = coinbase["vout"][0]
    external = core.rpc.decodescript("0014" + "17" * 20)["address"]
    prevout = {"txid": coinbase["txid"], "vout": prev["n"],
               "scriptPubKey": prev["scriptPubKey"]["hex"], "amount": float(prev["value"])}
    unsigned = core.rpc.createrawtransaction(
        [{"txid": prevout["txid"], "vout": prevout["vout"]}],
        {address: 1.0, external: round(prevout["amount"] - 1.0001, 8)})
    signed = core.rpc.signrawtransactionwithkey(
        unsigned, [FIXTURE_KEY], [prevout], "ALL|FORKID")
    if not signed["complete"]:
        raise RuntimeError(f"Could not sign synthetic CLN wallet funding: {signed}")
    txid = core.rpc.sendrawtransaction(signed["hex"])
    blockhash = core.generate_block(1, wait_for_mempool=txid)[0]
    wait_for(lambda: any(o["txid"] == txid and o["status"] == "confirmed"
                         for o in payer.rpc.listfunds()["outputs"]),
             "synthetic wallet funding confirmed", timeout=90)
    return {
        "txid": txid, "blockhash": blockhash, "address": address,
        "rawtx": signed["hex"], "funding_prevout": prevout,
        "fixture_coinbase_txid": coinbase["txid"],
        "fixture_coinbase_rawtx": coinbase["hex"],
        "fixture_coinbase_block": core.rpc.getblock(coinbase_blockhash, False),
        "funding_block": core.rpc.getblock(blockhash, False),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lightningd", required=True)
    parser.add_argument("--runtime-root", required=True)
    parser.add_argument("--runtime-manifest", required=True)
    parser.add_argument("--bitcoind", required=True)
    parser.add_argument("--bitcoin-cli", required=True)
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--hold-plugin", required=True)
    parser.add_argument("--run-root", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--rpc-port", type=int, default=29453)
    args = parser.parse_args()

    require_loopback_namespace()
    os.environ["TEST_NETWORK"] = "btg-regtest"
    import bitcoin
    # pyln's RPC helper chooses the cookie directory from python-bitcoinlib's
    # selected network. BTG uses Core's regtest cookie location.
    bitcoin.SelectParams("regtest")
    from pyln.testing.db import SqliteDbProvider
    from pyln.testing.utils import BitcoinD, LightningNode, NodeFactory, sync_blockheight, wait_for as pyln_wait

    lightningd = Path(args.lightningd).resolve()
    runtime_root = Path(args.runtime_root).resolve()
    runtime_manifest = Path(args.runtime_manifest).resolve()
    bitcoind_bin = Path(args.bitcoind).resolve()
    bitcoin_cli = Path(args.bitcoin_cli).resolve()
    fixture = Path(args.fixture).resolve()
    hold_plugin = Path(args.hold_plugin).resolve()
    # Keep the venv launcher path. Resolving this symlink points at system
    # python and loses pyln's installed site-packages for the custom plugin.
    python = Path(sys.executable)
    run_root = Path(args.run_root).resolve()
    evidence = Path(args.evidence).resolve()
    if run_root.exists() and any(run_root.iterdir()):
        raise SystemExit(f"run-root must be fresh and empty: {run_root}")
    if evidence.exists() and any(evidence.iterdir()):
        raise SystemExit(f"evidence path must be fresh and empty: {evidence}")
    run_root.mkdir(parents=True, exist_ok=True)
    evidence.mkdir(parents=True, exist_ok=True)
    plugin_launcher = run_root / "htlc_accepted_hold_plugin"
    plugin_launcher.write_text(
        f"#!/bin/sh\nexec {shlex.join([str(python), str(hold_plugin)])}\n", encoding="utf-8")
    plugin_launcher.chmod(0o755)
    for name, path, expected in (
        ("lightningd", lightningd, LIGHTNINGD_SHA256),
        ("bitcoind", bitcoind_bin, BITCOIND_SHA256),
        ("bitcoin-cli", bitcoin_cli, BITCOIN_CLI_SHA256),
        ("fixture", fixture, FIXTURE_SHA256),
        ("hold plugin", hold_plugin, "333565bb548595fb66b26be79eccea15b9167473a59ec27579a1441d5bd972e8"),
        ("manifest", runtime_manifest, "58c2f65ce402c592459cac82e0d04a7fe4b8ce72496a1ad54d58614bd53663db"),
    ):
        observed = sha256(path)
        if observed != expected:
            raise SystemExit(f"{name} SHA256 mismatch: {observed}")
    manifest_entries = {}
    for line in runtime_manifest.read_text(encoding="ascii").splitlines():
        digest, relpath = line.split(maxsplit=1)
        relpath = relpath.strip().removeprefix("./")
        manifest_entries[relpath] = digest.lower()
        installed = runtime_root / relpath
        if not installed.is_file() or sha256(installed) != digest.lower():
            raise SystemExit(f"installed runtime manifest mismatch: {relpath}")
    if lightningd != (runtime_root / "usr/local/bin/lightningd").resolve(strict=True):
        raise SystemExit("The selected daemon must belong to the verified installation")

    result = {
        "status": "FAIL",
        "network": "btg-regtest",
        "runtime_sha256": {
            "lightningd": sha256(lightningd),
            "bitcoind": sha256(bitcoind_bin),
            "bitcoin_cli": sha256(bitcoin_cli),
            "fixture": sha256(fixture),
            "hold_plugin": sha256(hold_plugin),
            "manifest": sha256(runtime_manifest),
            "installed_files": len(manifest_entries),
        },
        "peer_direction": "all CLN connections explicitly use 127.0.0.1",
        "core_peer_count": None,
    }
    core = None
    factory = None
    nodes = []
    executor = ThreadPoolExecutor(max_workers=4)
    try:
        class PinnedBitcoinD(BitcoinD):
            def __init__(self, bitcoin_dir, rpcport):
                super().__init__(bitcoin_dir=bitcoin_dir, rpcport=rpcport)
                self.cmd_line[0] = str(bitcoind_bin)
                self.cmd_line.extend([
                    "-regtest", "-listen=0", "-connect=0", "-dnsseed=0", "-fixedseeds=0",
                    "-discover=0", "-maxconnections=0",
                    f"-rpcport={self.rpcport}", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
                    f"-loadblock={fixture}", "-checkblockindex=0", "-fallbackfee=0.0002",
                ])

        class PinnedLightningNode(LightningNode):
            def __init__(self, *nargs, **nkwargs):
                nkwargs["executable"] = str(lightningd)
                super().__init__(*nargs, **nkwargs)

        core_dir = run_root / "core"
        core = PinnedBitcoinD(str(core_dir), args.rpc_port)
        core.start()
        wait_for(lambda: core.rpc.getblockchaininfo()["blocks"] >= 2056,
                 "fixture import through H2056", timeout=300)
        chain = core.rpc.getblockchaininfo()
        if chain.get("chain") != "regtest" or chain.get("blocks") != 2056:
            raise RuntimeError(f"unexpected Core tip: {chain}")
        peers = core.rpc.getpeerinfo()
        if peers:
            raise RuntimeError(f"Core has non-private peers: {peers}")
        sink = core.rpc.decodescript("0014" + "18" * 20)["address"]
        core.generate_block(1, to_addr=sink)
        chain = core.rpc.getblockchaininfo()
        if chain.get("blocks") != 2057:
            raise RuntimeError(f"failed to advance beyond fixture tip: {chain}")
        result["core_initial"] = {
            "chain": chain["chain"], "fixture_height": 2056, "height": chain["blocks"],
            "hash": chain["bestblockhash"], "peer_count": len(peers),
        }

        db_provider = SqliteDbProvider(str(run_root))
        factory = NodeFactory(
            request=None,
            testname="btg_stage3_recovery",
            bitcoind=core,
            executor=executor,
            directory=str(run_root / "cln"),
            db_provider=db_provider,
            node_cls=PinnedLightningNode,
            jsonschemas={},
        )

        payer = factory.get_node(start=True, wait_for_bitcoind_sync=False,
                                 may_reconnect=True, unused_grpc_port=False,
                                 options={"disable-plugin": "cln-grpc",
                                          "bitcoin-cli": str(bitcoin_cli)})
        receiver = factory.get_node(
            start=True,
            wait_for_bitcoind_sync=False,
            may_reconnect=True,
            unused_grpc_port=False,
            options={"plugin": str(plugin_launcher), "disable-plugin": "cln-grpc",
                     "bitcoin-cli": str(bitcoin_cli)},
        )
        nodes.extend([payer, receiver])
        if payer.info["id"] == receiver.info["id"]:
            raise RuntimeError("two fresh CLN peers unexpectedly share identity")

        wallet_funding = fund_cln_wallet(core, payer, evidence)
        result["wallet_funding"] = wallet_funding
        payer.rpc.connect(receiver.info["id"], "127.0.0.1", receiver.port)
        wait_for(lambda: any(p["id"] == receiver.info["id"]
                             for p in payer.rpc.listpeers()["peers"]),
                 "explicit loopback-only payer-to-receiver connection", timeout=30)
        opened = payer.rpc.fundchannel(
            receiver.info["id"], 2_000_000, announce=False)
        core.generate_block(1, wait_for_mempool=opened["txid"])
        wait_for(lambda: payer.rpc.listpeerchannels(receiver.info["id"])["channels"]
                 and payer.rpc.listpeerchannels(receiver.info["id"])["channels"][0]["state"] == "CHANNELD_NORMAL",
                 "private channel to become active", timeout=120)
        funding = opened
        channel = payer.rpc.listpeerchannels(receiver.info["id"])["channels"][0]
        if (channel.get("private") is not True
                or sorted(channel["channel_type"]["bits"]) not in ([12], [12, 46])):
            raise RuntimeError("Expected a private static-remote-key channel")
        channel_scid = channel.get("short_channel_id")
        result["channel"] = {
            "channel_id": funding["channel_id"],
            "channel_type": channel["channel_type"], "private": channel["private"],
            "funding_txid": funding["txid"],
            "funding_outnum": funding["outnum"],
            "short_channel_id": channel_scid,
        }

        amount_msat = 100_000_000
        invoice = receiver.rpc.invoice(
            amount_msat, "stage3-held-recovery", "synthetic held HTLC",
            preimage=PREIMAGE,
        )
        payment_hash = invoice["payment_hash"]
        route = payer.single_route(receiver.info["id"], amount_msat)
        payer.rpc.sendpay(
            route, payment_hash, payment_secret=invoice["payment_secret"])
        receiver.daemon.wait_for_log(f"holding htlc {payment_hash}")
        wait_for(
            lambda: len(payer.rpc.listpeerchannels(receiver.info["id"])["channels"][0]["htlcs"]) == 1
            and len(receiver.rpc.listpeerchannels(payer.info["id"])["channels"][0]["htlcs"]) == 1,
            "the held HTLC to be committed at both peers",
        )
        result["held_htlc"] = {
            "payment_hash": payment_hash,
            "amount_msat": amount_msat,
            "payer_htlcs": payer.rpc.listpeerchannels(receiver.info["id"])["channels"][0]["htlcs"],
            "receiver_htlcs": receiver.rpc.listpeerchannels(payer.info["id"])["channels"][0]["htlcs"],
        }

        backup = payer.rpc.staticbackup()["scb"]
        if not backup:
            raise RuntimeError("staticbackup returned no channel backup")
        original_net = Path(payer.daemon.lightning_dir) / "btg-regtest"
        backup_file = original_net / "emergency.recover"
        hsm_file = original_net / "hsm_secret"
        if not backup_file.is_file() or not hsm_file.is_file():
            raise RuntimeError("native emergency.recover or hsm_secret is missing")
        backup_bytes = backup_file.read_bytes()
        if not backup_bytes:
            raise RuntimeError("native emergency.recover is empty")
        result["backup"] = {
            "scb_count": len(backup),
            "scb_file_bytes": len(backup_bytes),
            "scb_file_sha256": hashlib.sha256(backup_bytes).hexdigest(),
            "hsm_secret_bytes": hsm_file.stat().st_size,
        }
        original_identity = payer.info["id"]
        original_port = payer.port
        payer.stop()
        if payer.daemon.proc.poll() is None:
            raise RuntimeError("original CLN identity is still running")

        recovered = factory.get_node(start=False, wait_for_bitcoind_sync=False,
                                     may_reconnect=True, unused_grpc_port=False,
                                     options={"disable-plugin": "cln-grpc",
                                              "bitcoin-cli": str(bitcoin_cli)})
        nodes.append(recovered)
        recovered_net = Path(recovered.daemon.lightning_dir) / "btg-regtest"
        shutil.copy2(hsm_file, recovered_net / "hsm_secret")
        shutil.copy2(backup_file, recovered_net / "emergency.recover")
        recovered.daemon.port = original_port
        recovered.daemon.opts["addr"] = f"127.0.0.1:{original_port}"
        recovered.port = original_port
        recovered.start(wait_for_bitcoind_sync=False)
        if recovered.info["id"] != original_identity:
            raise RuntimeError("fresh recovery directory did not restore original CLN identity")
        recovery = recovered.rpc.emergencyrecover()
        stubs = recovery["stubs"]
        if result["channel"]["channel_id"] not in stubs:
            raise RuntimeError(f"emergencyrecover did not restore backed up channel: {stubs}")
        result["recovery"] = {
            "original_stopped_before_recovery": True,
            "fresh_lightning_dir": recovered.daemon.lightning_dir,
            "identity_restored": recovered.info["id"],
            "stubs": stubs,
        }

        try:
            recovered.rpc.connect(receiver.info["id"], "127.0.0.1", receiver.port)
        except Exception as exc:
            # The peer may already have reconnected to the replacement on the old port.
            if "already connected" not in str(exc).lower():
                raise
        receiver.daemon.wait_for_log(
            "State changed from CHANNELD_NORMAL to AWAITING_UNILATERAL")
        recovered.daemon.wait_for_log(
            "Sending a bogus channel_reestablish message to make the peer unilaterally close the channel.")
        close_blocks = core.generate_block(5, wait_for_mempool=1)
        sync_blockheight(core, [receiver, recovered])
        wait_for(lambda: receiver.rpc.listfunds()["channels"]
                 and receiver.rpc.listfunds()["channels"][0]["state"] == "ONCHAIN",
                 "receiver channel enters ONCHAIN", timeout=90)
        wait_for(lambda: recovered.rpc.listfunds()["channels"]
                 and recovered.rpc.listfunds()["channels"][0]["state"] == "ONCHAIN",
                 "recovered channel enters ONCHAIN", timeout=90)

        funding_outpoint = {
            "txid": funding["txid"], "vout": funding["outnum"]
        }
        commitments = []
        close_block_data = []
        for blockhash in close_blocks:
            txids = core.rpc.getblock(blockhash)["tx"]
            close_block_data.append((blockhash, txids))
            for txid in txids[1:]:
                tx = core.rpc.decoderawtransaction(core.rpc.getrawtransaction(txid, False), True)
                if any(vin.get("txid") == funding_outpoint["txid"]
                       and vin.get("vout") == funding_outpoint["vout"]
                       for vin in tx["vin"]):
                    commitments.append((tx, blockhash, txids))
        if len(commitments) != 1:
            raise RuntimeError(f"expected exactly one channel close spending {funding_outpoint}: {commitments}")
        commitment_tx, commitment_block, commitment_txids = commitments[0]
        close_txid = commitment_tx["txid"]
        close_raw = core.rpc.getrawtransaction(close_txid, False)
        result["close"] = {
            "blockhash": commitment_block,
            "blockheight": core.rpc.getblockheader(commitment_block, True)["height"],
            "txids": commitment_txids,
            "mined_blocks": close_blocks,
            "txid": close_txid,
            "rawtx": close_raw,
            "funding_prevout": transaction_prevouts(core, close_raw),
            "rawblock": core.rpc.getblock(commitment_block, False),
        }

        result["held_htlc"]["release_rpc"] = receiver.rpc.releasehtlc(PREIMAGE)
        success_raw, success_txid, delay = receiver.wait_for_onchaind_tx(
            "OUR_HTLC_SUCCESS_TX", "OUR_UNILATERAL/THEIR_HTLC")
        # The HTLC success must be the exact transaction admitted on the chain.
        htlc_blockhash = core.generate_block(
            1, wait_for_mempool=[success_txid])[0]
        sync_blockheight(core, [receiver, recovered])
        if success_txid not in core.rpc.getblock(htlc_blockhash)["tx"]:
            raise RuntimeError("HTLC-success transaction is absent from its confirmed block")
        success_confirm = tx_confirmations(core, success_txid)
        if not success_confirm or success_confirm["blockhash"] != htlc_blockhash:
            raise RuntimeError("HTLC-success confirmation does not match the mined block")
        if success_confirm["raw"] != success_raw:
            raise RuntimeError("saved HTLC-success raw transaction differs from Core's confirmed witness bytes")
        success_decoded = core.rpc.decoderawtransaction(success_raw, True)
        success_witnesses = [vin.get("txinwitness", []) for vin in success_decoded["vin"]]
        if not any(PREIMAGE in witness for stack in success_witnesses for witness in stack):
            raise RuntimeError("confirmed HTLC-success witness does not contain the expected preimage")
        success_prevouts = transaction_prevouts(core, success_raw)
        if len(success_prevouts) != 1 or success_prevouts[0]["txid"] != close_txid:
            raise RuntimeError("HTLC-success transaction does not spend the expected commitment output")
        result["htlc_success"] = {
            "rawtx": success_raw,
            "delay_blocks": delay,
            "prevouts": success_prevouts,
            "preimage_stack": success_witnesses,
            "rawblock": core.rpc.getblock(htlc_blockhash, False),
            "confirmation": success_confirm,
        }

        sweep_raw, sweep_txid, sweep_delay = receiver.wait_for_onchaind_tx(
            "OUR_DELAYED_RETURN_TO_WALLET",
            "OUR_HTLC_SUCCESS_TX/DELAYED_OUTPUT_TO_US")
        for _ in range(sweep_delay + 2):
            if sweep_txid in core.rpc.getrawmempool():
                break
            core.generate_block(1)
            sync_blockheight(core, [receiver, recovered])
        if sweep_txid not in core.rpc.getrawmempool():
            raise RuntimeError("CLN delayed sweep did not enter Core mempool")
        sweep_blockhash = core.generate_block(
            1, wait_for_mempool=[sweep_txid])[0]
        sync_blockheight(core, [receiver, recovered])
        if sweep_txid not in core.rpc.getblock(sweep_blockhash)["tx"]:
            raise RuntimeError("delayed wallet sweep is absent from its confirmed block")
        sweep_confirm = tx_confirmations(core, sweep_txid)
        if not sweep_confirm or sweep_confirm["raw"] != sweep_raw:
            raise RuntimeError("saved sweep raw transaction differs from Core's confirmed witness bytes")
        sweep_decoded = core.rpc.decoderawtransaction(sweep_raw, True)
        sweep_prevouts = transaction_prevouts(core, sweep_raw)
        if len(sweep_prevouts) != 1 or sweep_prevouts[0]["txid"] != success_txid:
            raise RuntimeError("CSV sweep does not spend the confirmed HTLC-success output")
        result["sweep"] = {
            "rawtx": sweep_raw,
            "delay_blocks": sweep_delay,
            "prevouts": sweep_prevouts,
            "input_sequences": [vin["sequence"] for vin in sweep_decoded["vin"]],
            "rawblock": core.rpc.getblock(sweep_blockhash, False),
            "confirmation": sweep_confirm,
        }

        invoice_status = receiver.rpc.listinvoices("stage3-held-recovery")["invoices"][0]["status"]
        restored_channels = recovered.rpc.listfunds()["channels"]
        result["recovered_funds"] = {
            "restored_channel_states": restored_channels,
            "wallet_outputs": recovered.rpc.listfunds()["outputs"],
            "receiver_invoice_status_after_onchain_success": invoice_status,
        }
        if not restored_channels:
            raise RuntimeError("fresh recovered CLN directory has no recovered channel record")
        if not recovered.rpc.listfunds()["outputs"]:
            raise RuntimeError("fresh recovered CLN directory has no recovered wallet output")
        result["core_peer_count"] = len(core.rpc.getpeerinfo())
        if result["core_peer_count"] != 0:
            raise RuntimeError("Core unexpectedly established a peer connection")
        result["final_chain_height"] = core.rpc.getblockcount()
        result["status"] = "PASS"
    finally:
        cleanup_nodes = factory.nodes if factory is not None else nodes
        for node in reversed(cleanup_nodes):
            try:
                if node.daemon.proc and node.daemon.proc.poll() is None:
                    node.stop()
            except Exception:
                try:
                    node.daemon.stop()
                except Exception:
                    pass
        if core is not None and core.proc and core.proc.poll() is None:
            try:
                core.stop()
            except Exception:
                try:
                    core.proc.kill()
                    core.proc.wait()
                except Exception:
                    pass
        executor.shutdown(wait=True, cancel_futures=True)
        (evidence / "summary.json").write_text(
            json.dumps(result, indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        for node in nodes:
            log_path = Path(node.daemon.lightning_dir) / "log"
            if log_path.is_file():
                shutil.copy2(log_path, evidence / f"{Path(node.daemon.lightning_dir).name}.log")
        core_log = Path(core_dir) / "debug.log" if core is not None else None
        if core_log and core_log.is_file():
            shutil.copy2(core_log, evidence / "core.log")
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
