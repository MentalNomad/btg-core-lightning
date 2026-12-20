#!/usr/bin/env python3
"""Exercise the packaged bcli against pinned BTG Core 31.1 in an isolated netns."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time

BITCOIND_SHA256 = "65a606a77ff19db61ca0eb49e4923b9b3f2d803d89ead06457f770da0db003f0"
BITCOIN_CLI_SHA256 = "292b60a7a63fcb93fa0a8a92f632894be44486bfcc769ea230ba349f12aa3881"
FIXTURE_SHA256 = "4e0c4165cf373315e25fb2b8ab015070eeced2a4be884e74b7598d932b94f8e0"


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def receive(process, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([process.stdout], [], [], deadline - time.monotonic())
        if not ready:
            break
        line = process.stdout.readline()
        if not line:
            raise RuntimeError(f"bcli exited while waiting for response: {process.poll()}")
        if not line.strip():
            continue
        try:
            return json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"non-JSON bcli stdout line: {line!r}") from exc
    raise TimeoutError("timed out waiting for bcli protocol response")


def send(process, request):
    process.stdin.write((json.dumps(request, separators=(",", ":")) + "\n").encode())
    process.stdin.flush()
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        response = receive(process, max(1, deadline - time.monotonic()))
        if response.get("id") == request["id"]:
            return response
    raise TimeoutError(f"timed out waiting for bcli response id {request['id']}")


def cli(binary, datadir, port, *args, timeout=30):
    return subprocess.run(
        [binary, "-regtest", f"-datadir={datadir}", "-rpcconnect=127.0.0.1",
         f"-rpcport={port}", *args],
        check=True, text=True, capture_output=True, timeout=timeout,
    ).stdout.strip()


def wait_for_core(binary, datadir, port, process, timeout=300):
    deadline = time.monotonic() + timeout
    last_error = "not ready"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"bitcoind exited with {process.returncode}; see core.log")
        try:
            info = json.loads(cli(binary, datadir, port, "getblockchaininfo", timeout=5))
            if info.get("blocks", 0) >= 2001:
                return info
            last_error = f"fixture import at height {info.get('blocks', 0)}"
        except Exception as exc:  # retry only during bounded startup
            last_error = str(exc)
            time.sleep(1)
    raise TimeoutError(f"Core RPC did not become ready: {last_error}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bitcoind", required=True)
    parser.add_argument("--bitcoin-cli", required=True)
    parser.add_argument("--bcli", required=True)
    parser.add_argument("--expected-bcli-sha256", required=True)
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--run-root", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--rpc-port", type=int, default=29443)
    args = parser.parse_args()

    bitcoind = str(Path(args.bitcoind).resolve())
    bitcoin_cli = str(Path(args.bitcoin_cli).resolve())
    bcli = str(Path(args.bcli).resolve())
    fixture = str(Path(args.fixture).resolve())
    run_root = Path(args.run_root).resolve()
    evidence = Path(args.evidence).resolve()
    if run_root.exists() and any(run_root.iterdir()):
        raise SystemExit(f"run-root must be fresh and empty: {run_root}")
    if evidence.exists() and any(evidence.iterdir()):
        raise SystemExit(f"evidence path must be fresh and empty: {evidence}")
    run_root.mkdir(parents=True, exist_ok=True)
    evidence.mkdir(parents=True, exist_ok=True)
    datadir = run_root / "core"
    lightning_dir = run_root / "lightning"
    datadir.mkdir()
    lightning_dir.mkdir()

    observed_hashes = {
        "bitcoind": sha256(bitcoind),
        "bitcoin_cli": sha256(bitcoin_cli),
        "bcli": sha256(bcli),
        "fixture": sha256(fixture),
    }
    expected = {
        "bitcoind": BITCOIND_SHA256,
        "bitcoin_cli": BITCOIN_CLI_SHA256,
        "fixture": FIXTURE_SHA256,
    }
    expected["bcli"] = args.expected_bcli_sha256.lower()
    for name, value in expected.items():
        if observed_hashes[name] != value:
            raise SystemExit(f"{name} SHA256 mismatch: {observed_hashes[name]}")

    core_log = open(evidence / "core.log", "wb")
    bcli_log = open(evidence / "bcli.stderr.log", "wb")
    core = None
    plugin = None
    result = {"status": "FAIL", "hashes": observed_hashes, "rpc_port": args.rpc_port}
    try:
        core_args = [
            bitcoind, "-regtest", f"-datadir={datadir}", "-server=1",
            "-listen=0", "-connect=0", "-dnsseed=0", "-fixedseeds=0",
            "-discover=0", "-maxconnections=0", "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1", f"-rpcport={args.rpc_port}",
            "-fallbackfee=0.00001", f"-loadblock={fixture}",
        ]
        core = subprocess.Popen(core_args, stdin=subprocess.DEVNULL,
                                stdout=core_log, stderr=subprocess.STDOUT,
                                start_new_session=True)
        chain = wait_for_core(bitcoin_cli, str(datadir), args.rpc_port, core)
        if chain.get("chain") != "regtest":
            raise RuntimeError(f"fixture chain is not BTG regtest: {chain}")
        peers = json.loads(cli(bitcoin_cli, str(datadir), args.rpc_port, "getpeerinfo"))
        if peers:
            raise RuntimeError(f"unexpected Core peers in offline qualification: {peers}")

        plugin = subprocess.Popen([bcli], cwd=lightning_dir, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=bcli_log,
                                  bufsize=0, start_new_session=True)
        manifest = send(plugin, {"jsonrpc": "2.0", "id": 1,
                                 "method": "getmanifest",
                                 "params": {"allow-deprecated-apis": False}})
        if "result" not in manifest or not any(
                command.get("name") == "getchaininfo"
                for command in manifest["result"].get("rpcmethods", [])):
            raise RuntimeError(f"packaged bcli manifest lacks getchaininfo: {manifest}")

        init_result = send(plugin, {
            "jsonrpc": "2.0", "id": 2, "method": "init",
            "params": {
                "configuration": {
                    "lightning-dir": str(lightning_dir),
                    "network": "btg-regtest",
                    "feature_set": {},
                    "rpc-file": str(lightning_dir / "lightning-rpc"),
                },
                "options": {
                    "bitcoin-cli": bitcoin_cli,
                    "bitcoin-datadir": str(datadir),
                    "bitcoin-rpcport": args.rpc_port,
                },
            },
        })
        if init_result.get("error"):
            raise RuntimeError(f"bcli rejected qualified Core: {init_result}")

        stable = send(plugin, {"jsonrpc": "2.0", "id": 3,
                               "method": "getchaininfo", "params": {"last_height": 0}})
        if stable.get("result", {}).get("chain") != "regtest" or \
                stable["result"].get("blockcount", 0) < 2001:
            raise RuntimeError(f"bcli stable-tip result did not qualify: {stable}")

        fork_hash = cli(bitcoin_cli, str(datadir), args.rpc_port,
                        "getblockhash", "2000")
        cli(bitcoin_cli, str(datadir), args.rpc_port, "invalidateblock", fork_hash)
        rolled_back = json.loads(cli(bitcoin_cli, str(datadir), args.rpc_port,
                                     "getblockchaininfo"))
        if rolled_back.get("blocks") != 1999:
            raise RuntimeError(f"synthetic reorg did not land at H1999: {rolled_back}")
        refused = send(plugin, {"jsonrpc": "2.0", "id": 4,
                                "method": "getchaininfo", "params": {"last_height": 0}})
        err_message = refused.get("error", {}).get("message", "")
        if "below the qualified post-fork boundary" not in err_message:
            raise RuntimeError(f"bcli did not fail closed after rollback: {refused}")

        refused_block = send(plugin, {
            "jsonrpc": "2.0", "id": 5, "method": "getrawblockbyheight",
            "params": {"height": 1999},
        })
        block_err = refused_block.get("error", {}).get("message", "")
        if "below the qualified post-fork boundary" not in block_err:
            raise RuntimeError(
                f"ordinary block polling did not fail closed after rollback: {refused_block}")

        refused_broadcast = send(plugin, {
            "jsonrpc": "2.0", "id": 6, "method": "sendrawtransaction",
            "params": {"tx": "020000000000", "allowhighfees": False},
        })
        broadcast_err = refused_broadcast.get("error", {}).get("message", "")
        if "below the qualified post-fork boundary" not in broadcast_err:
            raise RuntimeError(
                f"transaction broadcast did not fail closed after rollback: {refused_broadcast}")

        result.update({
            "status": "PASS",
            "core_initial_chain": {"blocks": chain["blocks"], "chain": chain["chain"]},
            "core_peer_count": len(peers),
            "bcli_manifest": "getchaininfo registered",
            "bcli_stable_tip_result": stable,
            "reorg_tip_height": rolled_back["blocks"],
            "bcli_reorg_result": refused,
            "bcli_reorg_block_poll_result": refused_block,
            "bcli_reorg_broadcast_result": refused_broadcast,
        })
    finally:
        if plugin is not None and plugin.poll() is None:
            plugin.send_signal(signal.SIGTERM)
            try:
                plugin.wait(timeout=10)
            except subprocess.TimeoutExpired:
                plugin.kill()
                plugin.wait()
        if core is not None and core.poll() is None:
            core.send_signal(signal.SIGTERM)
            try:
                core.wait(timeout=20)
            except subprocess.TimeoutExpired:
                core.kill()
                core.wait()
        result["process_exits"] = {
            "bcli": plugin.returncode if plugin else None,
            "bitcoind": core.returncode if core else None,
        }
        core_log.close()
        bcli_log.close()
        (evidence / "summary.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())