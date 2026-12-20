#!/usr/bin/env python3
"""Qualify a pinned, project-owned BTG Core Windows runtime offline."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[2]
RUN_ID = "core-env-02"
RPC_PORTS = {"main": 29831, "test": 29832, "signet": 29833, "regtest-a": 29834, "regtest-b": 29835}
P2P_PORTS = {"regtest-a": 29836, "regtest-b": 29837}


class Node:
    def __init__(self, name: str, chain: str | None, datadir: Path, daemon: Path, cli: Path, logdir: Path,
                 listen_port: int | None = None, connect: str | None = None,
                 loadblock: Path | None = None):
        self.name, self.chain, self.datadir = name, chain, datadir
        self.rpcport = RPC_PORTS[name]
        self.daemon, self.cli, self.logdir = daemon, cli, logdir
        self.listen_port, self.connect = listen_port, connect
        self.loadblock = loadblock
        self.proc: subprocess.Popen | None = None
        self.log = None

    def start(self):
        self.datadir.mkdir(parents=True, exist_ok=False)
        args = [str(self.daemon), f"-datadir={self.datadir}"]
        if self.chain:
            args.append(f"-{self.chain}")
        if self.loadblock:
            args.append(f"-loadblock={self.loadblock}")
        args += ["-server=1", "-daemon=0", "-printtoconsole=1", f"-rpcport={self.rpcport}",
                "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", "-dnsseed=0", "-discover=0",
                "-fixedseeds=0", "-listenonion=0", "-natpmp=0", "-checkblockindex=0",
                "-maxtipage=2147483647", "-par=2"]
        if self.listen_port is None:
            args += ["-listen=0", "-connect=0"]
        else:
            args += ["-listen=1", f"-bind=127.0.0.1:{self.listen_port}"]
            args += [f"-connect={self.connect}" if self.connect else "-connect=0"]
        self.log = (self.logdir / f"{self.name}.log").open("wb")
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=self.log,
                                     stderr=subprocess.STDOUT,
                                     creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        self.wait_rpc()

    def wait_rpc(self):
        deadline = time.monotonic() + 30
        last = None
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.name} exited during startup: {self.proc.returncode}")
            try:
                self.call("getblockchaininfo")
                return
            except Exception as exc:  # startup RPC can be briefly unavailable
                last = exc
                time.sleep(.2)
        raise RuntimeError(f"{self.name} RPC did not become ready: {last}")

    def call(self, method: str, params=None, wallet: str | None = None):
        cookie_subdir = {None: "", "testnet": "testnet3", "signet": "signet", "regtest": "regtest"}[self.chain]
        cookie_path = self.datadir / cookie_subdir / ".cookie"
        token = cookie_path.read_text(encoding="ascii").strip()
        auth = base64.b64encode(token.encode()).decode()
        path = f"/wallet/{wallet}" if wallet else "/"
        body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method,
                           "params": params if params is not None else []}).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{self.rpcport}{path}", data=body,
                                         headers={"Authorization": f"Basic {auth}",
                                                  "Content-Type": "application/json"})
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(request, timeout=240) as response:
                result = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8", "replace")
            raise RuntimeError(f"{self.name} {method} HTTP {exc.code}: {payload}") from exc
        if result.get("error"):
            raise RuntimeError(f"{self.name} {method}: {result['error']}")
        return result["result"]

    def call_cli(self, method: str):
        args = [str(self.cli), f"-datadir={self.datadir}", f"-rpcconnect=127.0.0.1",
                f"-rpcport={self.rpcport}"]
        if self.chain:
            args.append(f"-{self.chain}")
        args += ["-rpcwait", method]
        result = subprocess.run(args, capture_output=True, text=True, timeout=30, check=True)
        return json.loads(result.stdout)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.call("stop")
            except Exception:
                pass
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                self.proc.wait(timeout=5)
        if self.log and not self.log.closed:
            self.log.close()


def wait_for(predicate, label, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(.25)
    raise RuntimeError(f"timed out waiting for {label}")


def rpc_port_free(port: int):
    with socket.socket() as sock:
        return sock.connect_ex(("127.0.0.1", port)) != 0


def mine_bounded(node: Node, blocks: int, address: str, batch: int = 64):
    mined = 0
    while mined < blocks:
        count = min(batch, blocks - mined)
        result = node.call("generatetoaddress", [count, address])
        if len(result) != count:
            raise RuntimeError(f"generatetoaddress returned {len(result)} of {count} requested blocks")
        mined += len(result)


def mine_unowned_bounded(node: Node, blocks: int, descriptor: str, batch: int = 64):
    mined = 0
    while mined < blocks:
        count = min(batch, blocks - mined)
        result = node.call("generatetodescriptor", [count, descriptor])
        if len(result) != count:
            raise RuntimeError(f"generatetodescriptor returned {len(result)} of {count} requested blocks")
        mined += len(result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", type=Path, default=ROOT / "integration" / "core_environment" / "runtime")
    parser.add_argument("--bitcoind", type=Path)
    parser.add_argument("--bitcoin-cli", type=Path)
    parser.add_argument("--expected-bitcoind-sha256")
    parser.add_argument("--expected-bitcoin-cli-sha256")
    parser.add_argument("--fixture-block-file", type=Path,
                        default=ROOT / "build" / "fixtures" / "btg21-regtest-0-2056.dat")
    parser.add_argument("--fixture-manifest", type=Path,
                        default=ROOT / "build" / "fixtures" / "manifest.json")
    parser.add_argument("--run-root", type=Path, default=ROOT / "run" / "core" / RUN_ID)
    parser.add_argument("--evidence", type=Path, default=ROOT / "evidence" / "core" / RUN_ID)
    args = parser.parse_args()
    runtime, runroot, evidence = args.runtime.resolve(), args.run_root.resolve(), args.evidence.resolve()
    daemon = (args.bitcoind or (runtime / "bitcoind.exe")).resolve()
    cli = (args.bitcoin_cli or (runtime / "bitcoin-cli.exe")).resolve()
    if not daemon.is_file() or not cli.is_file():
        raise SystemExit(f"missing project-owned runtime at {runtime}")
    fixture_path = args.fixture_block_file.resolve()
    manifest_path = args.fixture_manifest.resolve()
    if not fixture_path.is_file() or not manifest_path.is_file():
        raise SystemExit("missing project-owned BTG regtest fixture or its manifest")
    fixture_hash = hashlib.sha256(fixture_path.read_bytes()).hexdigest().upper()
    if fixture_hash != "4E0C4165CF373315E25FB2B8AB015070EECED2A4BE884E74B7598D932B94F8E0":
        raise SystemExit("BTG21 regtest fixture SHA-256 mismatch")
    for port in (*RPC_PORTS.values(), *P2P_PORTS.values()):
        if not rpc_port_free(port):
            raise SystemExit(f"required loopback port already occupied: {port}")
    if runroot.exists() or evidence.exists():
        raise SystemExit("run/evidence target already exists; choose a fresh run id")
    observations = {"runtime": {}, "networks": {}, "regtest": {},
                    "fixture": {"path": str(fixture_path), "sha256": fixture_hash}}
    binary_hashes = {"bitcoind": hashlib.sha256(daemon.read_bytes()).hexdigest().upper(),
                     "bitcoin-cli": hashlib.sha256(cli.read_bytes()).hexdigest().upper()}
    observations["runtime"].update(binary_hashes)
    expected_hashes = {"bitcoind": args.expected_bitcoind_sha256,
                       "bitcoin-cli": args.expected_bitcoin_cli_sha256}
    explicit_binaries = bool(args.bitcoind or args.bitcoin_cli)
    for label, binary in (("bitcoind", daemon), ("bitcoin-cli", cli)):
        expected = expected_hashes[label]
        if explicit_binaries and not expected:
            raise SystemExit(f"--{label} requires --expected-{label}-sha256")
        if expected and binary_hashes[label] != expected.upper():
            raise SystemExit(f"{label} SHA-256 does not match its explicit pin")
    runroot.mkdir(parents=True)
    evidence.mkdir(parents=True)
    (runroot / "logs").mkdir()
    (runroot / "versioncheck").mkdir()
    nodes: list[Node] = []
    all_nodes: list[Node] = []
    observations["runtime"]["bitcoind_version"] = subprocess.run(
        [str(daemon), f"-datadir={runroot / 'versioncheck'}", "-version"],
        capture_output=True, text=True, check=True).stdout.splitlines()[0]
    observations["runtime"]["bitcoin_cli_version"] = subprocess.run(
        [str(cli), f"-datadir={runroot / 'versioncheck'}", "-version"],
        capture_output=True, text=True, check=True).stdout.splitlines()[0]
    successful_summary = None
    try:
        # Observe each supported network without seeds, peer connections, or public listeners.
        for name, chain in (("main", None), ("test", "testnet"), ("signet", "signet")):
            node = Node(name, chain, runroot / name, daemon, cli, runroot / "logs")
            nodes.append(node)
            all_nodes.append(node)
            node.start()
            info = node.call("getblockchaininfo")
            cli_info = node.call_cli("getblockchaininfo")
            net = node.call("getnetworkinfo")
            decoded = node.call("decodescript", ["0014" + "00" * 20])
            address = decoded.get("address")
            observations["networks"][name] = {"blockchaininfo": info, "networkinfo": net,
                                               "bitcoin_cli_blockchaininfo": cli_info,
                                               "address": address,
                                               "decoded_witness_script": decoded,
                                               "peerinfo": node.call("getpeerinfo")}
            genesis = node.call("getblockheader", [node.call("getblockhash", [0]), True])
            observations["networks"][name]["genesis_header"] = genesis
            (evidence / f"{name}-genesis-header.hex").write_text(
                node.call("getblockheader", [node.call("getblockhash", [0]), False]) + "\n", encoding="ascii")
            node.stop()
            nodes.remove(node)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("last_height") != 2056 or len(manifest.get("blocks", [])) != 2057:
            raise RuntimeError("fixture manifest does not describe the expected H0–H2056 corpus")
        fixture_height = 1999
        prefix_tip = manifest["blocks"][fixture_height]
        if prefix_tip.get("height") != fixture_height:
            raise RuntimeError("fixture manifest block order is invalid at the fork boundary")
        prefix_length = prefix_tip["record_offset"] + 8 + prefix_tip["length"]
        fixture_bytes = fixture_path.read_bytes()
        prefix_path = runroot / f"btg21-regtest-0-{fixture_height}.dat"
        prefix_path.write_bytes(fixture_bytes[:prefix_length])
        observations["fixture"].update({"source_commit": manifest["provenance"]["source_commit"],
                                        "network": manifest["network"], "message_start": manifest["message_start"],
                                        "prefix_last_height": fixture_height, "prefix_bytes": prefix_length,
                                        "prefix_sha256": hashlib.sha256(prefix_path.read_bytes()).hexdigest().upper()})

        a = Node("regtest-a", "regtest", runroot / "regtest-a", daemon, cli, runroot / "logs",
                 listen_port=P2P_PORTS["regtest-a"], loadblock=prefix_path)
        nodes.append(a)
        all_nodes.append(a)
        a.start()
        wait_for(lambda: a.call("getblockchaininfo")["blocks"] == fixture_height,
                 f"project fixture import through H{fixture_height}", 120)
        # Public synthetic private key from the pinned Core functional test framework.
        # It controls only the synthetic P2PKH coinbase in this private regtest fixture.
        funding_key = "cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW"
        funding_descriptor = a.call("getdescriptorinfo", [f"pkh({funding_key})"])["descriptor"]
        address = a.call("deriveaddresses", [funding_descriptor])[0]
        spend_address = address
        observations["regtest"]["address"] = address
        genesis_hash = a.call("getblockhash", [0])
        observations["regtest"]["genesis_hash"] = genesis_hash
        observations["regtest"]["getdeploymentinfo_height0"] = a.call("getdeploymentinfo", [genesis_hash])
        observations["regtest"]["decoded_v0_witness_script"] = a.call("decodescript", ["0014" + "00" * 20])

        # Use a mature, fixture-only P2PKH coinbase for this ForkID domain control.
        first_hash = a.call("getblockhash", [1])
        first_block = a.call("getblock", [first_hash, 2])
        coinbase = first_block["tx"][0]
        funding_script = a.call("validateaddress", [address])["scriptPubKey"]
        funding_output = next((out for out in coinbase["vout"]
                               if out.get("scriptPubKey", {}).get("hex") == funding_script), None)
        if not funding_output:
            raise RuntimeError("fixture regtest funding coinbase did not pay the selected synthetic test key")
        funding_prevout = {"txid": coinbase["txid"], "vout": funding_output["n"],
                           "scriptPubKey": funding_output["scriptPubKey"]["hex"],
                           "amount": funding_output["value"]}
        if not funding_prevout["scriptPubKey"].startswith("76a914"):
            raise RuntimeError("fixture synthetic funding output is not P2PKH")
        # Mine through both BTG regtest proof regimes, capturing Core-produced raw boundary headers.
        for height in (0, 1, 431, 432, 1999):
            blockhash = a.call("getblockhash", [height])
            verbose = a.call("getblockheader", [blockhash, True])
            raw = a.call("getblockheader", [blockhash, False])
            observations["regtest"].setdefault("headers", {})[str(height)] = verbose
            (evidence / f"regtest-header-{height}.hex").write_text(raw + "\n", encoding="ascii")
        observations["regtest"]["getdeploymentinfo_height430"] = a.call(
            "getdeploymentinfo", [a.call("getblockhash", [430])])
        observations["regtest"]["getdeploymentinfo_height431"] = a.call(
            "getdeploymentinfo", [a.call("getblockhash", [431])])
        observations["regtest"]["csv_segwit_active_at_1999"] = a.call("getdeploymentinfo")
        observations["regtest"]["template_height2000"] = a.call("getblocktemplate", [{"rules": ["segwit"]}])
        # A fixture P2PKH spend is tested against the pre- and post-fork signature domains.
        unsigned = a.call("createrawtransaction", [
            [{"txid": funding_prevout["txid"], "vout": funding_prevout["vout"]}],
            {spend_address: round(float(funding_prevout["amount"]) - 0.0001, 8)},
        ])
        legacy_signed = a.call("signrawtransactionwithkey", [unsigned, [funding_key], [funding_prevout], "ALL"])
        if not legacy_signed.get("complete"):
            raise RuntimeError(f"legacy-domain synthetic witness signing incomplete: {legacy_signed}")
        pre_fork_block = a.call("generateblock", [address, [legacy_signed["hex"]], False])
        (evidence / "regtest-prefork-legacy-control-block.hex").write_text(pre_fork_block["hex"] + "\n", encoding="ascii")
        (evidence / "regtest-forkid-control-transactions.json").write_text(json.dumps({
            "prevout": funding_prevout,
            "unsigned": unsigned, "legacy_domain": legacy_signed["hex"],
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        a.call("generatetoaddress", [1, address])  # height 2000; legacy Equihash parameter set
        blockhash = a.call("getblockhash", [2000])
        observations["regtest"]["headers"]["2000"] = a.call("getblockheader", [blockhash, True])
        (evidence / "regtest-header-2000.hex").write_text(
            a.call("getblockheader", [blockhash, False]) + "\n", encoding="ascii")
        observations["regtest"]["template_height2001"] = a.call("getblocktemplate", [{"rules": ["segwit"]}])
        forkid_signed = a.call("signrawtransactionwithkey", [unsigned, [funding_key], [funding_prevout], "ALL|FORKID"])
        if not forkid_signed.get("complete"):
            raise RuntimeError(f"BTG ForkID synthetic witness signing incomplete: {forkid_signed}")
        try:
            a.call("generateblock", [address, [legacy_signed["hex"]], False])
        except RuntimeError as exc:
            rejection = str(exc)
            required_rejection_parts = ("HTTP 500", '"code":-25', "TestBlockValidity failed",
                                        "block-script-verify-flag-failed",
                                        "Signature hash type missing or not understood")
            if not all(part in rejection for part in required_rejection_parts):
                raise RuntimeError(f"post-fork legacy-domain rejection had the wrong shape: {rejection}") from exc
            observations["regtest"]["postfork_legacy_domain_rejection"] = rejection
        else:
            raise RuntimeError("post-fork block validation accepted legacy-domain witness signature")
        post_fork_block = a.call("generateblock", [address, [forkid_signed["hex"]], True])
        observations["regtest"]["postfork_forkid_acceptance"] = post_fork_block
        txid = a.call("decoderawtransaction", [forkid_signed["hex"]])["txid"]
        observations["regtest"]["forkid_txid"] = txid
        mined_block = a.call("getblock", [post_fork_block["hash"], 2])
        observations["regtest"]["postfork_block_with_forkid_tx"] = mined_block
        if txid not in [item["txid"] for item in mined_block.get("tx", [])]:
            raise RuntimeError("accepted ForkID transaction was not included in the generated block")
        (evidence / "regtest-forkid-control-transactions.json").write_text(json.dumps({
            "prevout": funding_prevout,
            "unsigned": unsigned, "legacy_domain": legacy_signed["hex"],
            "btg_forkid_domain": forkid_signed["hex"],
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        blockhash = a.call("getblockhash", [2001])
        observations["regtest"]["headers"]["2001"] = a.call("getblockheader", [blockhash, True])
        (evidence / "regtest-header-2001.hex").write_text(
            a.call("getblockheader", [blockhash, False]) + "\n", encoding="ascii")
        for height in (1999, 2000, 2001):
            blockhash = a.call("getblockhash", [height])
            (evidence / f"regtest-block-{height}.hex").write_text(
                a.call("getblock", [blockhash, False]) + "\n", encoding="ascii")
        (evidence / "regtest-block-1.hex").write_text(
            a.call("getblock", [a.call("getblockhash", [1]), False]) + "\n", encoding="ascii")
        observations["regtest"]["tip_a"] = a.call("getblockchaininfo")
        observations["regtest"]["checkchain_a"] = a.call("getchaintips")

        b = Node("regtest-b", "regtest", runroot / "regtest-b", daemon, cli, runroot / "logs",
                 listen_port=P2P_PORTS["regtest-b"], connect=f"127.0.0.1:{P2P_PORTS['regtest-a']}")
        nodes.append(b)
        all_nodes.append(b)
        b.start()
        wait_for(lambda: len(b.call("getpeerinfo")) == 1, "explicit loopback P2P connection")
        wait_for(lambda: b.call("getblockchaininfo")["blocks"] == 2001, "synthetic chain sync", 90)
        peer_b = b.call("getpeerinfo")
        peer_a = a.call("getpeerinfo")
        observations["regtest"]["peerinfo_b"] = peer_b
        observations["regtest"]["peerinfo_a"] = peer_a
        observations["regtest"]["tip_b"] = b.call("getblockchaininfo")
        if peer_b[0].get("inbound") is not False or peer_b[0].get("addr") != f"127.0.0.1:{P2P_PORTS['regtest-a']}":
            raise RuntimeError("regtest-b was not outbound to the exact configured loopback endpoint")
        if peer_a[0].get("inbound") is not True or not peer_a[0].get("addr", "").startswith("127.0.0.1:"):
            raise RuntimeError("regtest-a did not receive the expected inbound loopback peer")
        if peer_a[0].get("addrbind") and peer_a[0]["addrbind"] != f"127.0.0.1:{P2P_PORTS['regtest-a']}":
            raise RuntimeError("regtest-a inbound peer did not bind to the configured loopback listener")
        observations["regtest"]["decoded_witness_script"] = a.call("decodescript", ["0014" + "00" * 20])

        expected_chains = {"main": "main", "test": "test", "signet": "signet"}
        expected_genesis = {
            "main": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
            "test": "00000000e0781ebe24b91eedc293adfea2f557b53ec379e78959de3853e6f9f6",
            "signet": "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
        }
        expected_prefixes = {"main": "btg", "test": "tbtg", "signet": "tbtg"}
        for name, expected_chain in expected_chains.items():
            record = observations["networks"][name]
            if record["blockchaininfo"]["chain"] != expected_chain:
                raise RuntimeError(f"{name} selected wrong chain identity")
            if record["blockchaininfo"]["bestblockhash"] != expected_genesis[name]:
                raise RuntimeError(f"{name} selected an unexpected genesis block")
            if record["bitcoin_cli_blockchaininfo"] != record["blockchaininfo"]:
                raise RuntimeError(f"{name} RPC and selected bitcoin-cli responses differ")
            if not record["networkinfo"]["subversion"].startswith("/Bitcoin Gold:"):
                raise RuntimeError(f"{name} RPC version does not identify Bitcoin Gold")
            if record["address"].split("1", 1)[0] != expected_prefixes[name]:
                raise RuntimeError(f"{name} address HRP does not match BTG identity")
            if name == "signet" and record["blockchaininfo"].get("signet_challenge") != (
                    "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430"
                    "210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae"):
                raise RuntimeError("signet challenge does not match the BTG default")
            if record["peerinfo"]:
                raise RuntimeError(f"{name} offline identity probe unexpectedly has peers")
        if observations["regtest"]["genesis_hash"] != "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206":
            raise RuntimeError("regtest selected an unexpected genesis block")
        if observations["fixture"]["message_start"] != "fabfb5da":
            raise RuntimeError("synthetic regtest fixture did not carry BTG regtest message-start bytes")
        genesis_deployments = observations["regtest"]["getdeploymentinfo_height0"]["deployments"]
        segwit_at_genesis = genesis_deployments["segwit"]
        if not segwit_at_genesis["active"] or segwit_at_genesis["height"] != 0:
            raise RuntimeError("BTG regtest SegWit is not active from height zero")
        witness_address = observations["regtest"]["decoded_v0_witness_script"].get("address", "")
        if not witness_address.startswith("btgrt1"):
            raise RuntimeError("regtest v0 witness script decoded to the wrong BTG HRP")
        dep430 = observations["regtest"]["getdeploymentinfo_height430"]["deployments"]["csv"]
        dep431 = observations["regtest"]["getdeploymentinfo_height431"]["deployments"]["csv"]
        if dep430["active"] or not dep431["active"] or dep430["height"] != 432 or dep431["height"] != 432:
            raise RuntimeError("BTG regtest CSV activation boundary did not match expected 432")
        if observations["regtest"]["template_height2000"]["equihashn"] != 48 or observations["regtest"]["template_height2000"]["equihashk"] != 5:
            raise RuntimeError("BTG regtest legacy Equihash parameters mismatch at height 2000")
        if observations["regtest"]["template_height2001"]["equihashn"] != 96 or observations["regtest"]["template_height2001"]["equihashk"] != 5:
            raise RuntimeError("BTG regtest upgraded Equihash parameters mismatch at height 2001")
        if not observations["regtest"]["tip_a"]["chainwork"] or not observations["regtest"]["template_height2000"].get("default_witness_commitment"):
            raise RuntimeError("regtest proof or SegWit template evidence missing")
        for height, expected_bytes in ((1999, 141), (2000, 177), (2001, 209)):
            raw = (evidence / f"regtest-header-{height}.hex").read_text(encoding="ascii").strip()
            if len(raw) // 2 != expected_bytes:
                raise RuntimeError(f"raw BTG header RPC encoding length mismatch at {height}")
        if len(peer_a) != 1 or len(peer_b) != 1:
            raise RuntimeError("regtest pair did not have exactly one peer each")
        if observations["regtest"]["tip_a"]["bestblockhash"] != observations["regtest"]["tip_b"]["bestblockhash"]:
            raise RuntimeError("regtest peer tip hashes differ")

        (evidence / "rpc-observations.json").write_text(json.dumps(observations, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        successful_summary = {
            "status": "PASS",
            "height": observations["regtest"]["tip_a"]["blocks"],
            "chains": {key: value["blockchaininfo"]["chain"] for key, value in observations["networks"].items()},
            "genesis": {key: value["blockchaininfo"]["bestblockhash"] for key, value in observations["networks"].items()},
            "equihash": {"height_2000": [observations["regtest"]["template_height2000"]["equihashn"], observations["regtest"]["template_height2000"]["equihashk"]],
                          "height_2001": [observations["regtest"]["template_height2001"]["equihashn"], observations["regtest"]["template_height2001"]["equihashk"]]},
            "segwit_address_prefix": witness_address.split("1", 1)[0],
            "peer_count_each": [len(peer_a), len(peer_b)],
            "blockhashes": {h: obj["hash"] for h, obj in observations["regtest"]["headers"].items()},
            "runtime_sha256": observations["runtime"],
        }
    finally:
        for node in reversed(nodes):
            node.stop()
        statuses = {node.name: node.proc.returncode if node.proc else None for node in all_nodes}
        (runroot / "process-exits.json").write_text(json.dumps(statuses, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if all(status == 0 for status in statuses.values()):
            (evidence / "process-exits.json").write_text(json.dumps(statuses, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if successful_summary and all(status == 0 for status in statuses.values()):
            (evidence / "summary.json").write_text(json.dumps(successful_summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps(successful_summary, indent=2, sort_keys=True))
        elif successful_summary:
            raise RuntimeError(f"qualification command failed its normal-exit gate: {statuses}")


if __name__ == "__main__":
    main()
