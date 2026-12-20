#!/usr/bin/env python3
"""Qualify the BTG CLN wallet signer through its regular RPCs on an isolated chain."""
import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

if not __debug__:
    raise SystemExit("Qualification requires Python assertions. Disable -O and PYTHONOPTIMIZE.")

from pyln.client import LightningRpc, RpcError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parent))
from core_environment.qualify import Node, wait_for


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_KEY = "cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW"
FIXTURE_TIP = "0748f4f8560d29c4f9d316af0e1544cc7d3999444600b473e22e8c614ce5911e"
BELOW_FORK = "BTG backend tip is below the qualified post-fork boundary"


def require_namespace():
    def ip(*args):
        return json.loads(subprocess.check_output(["/usr/sbin/ip", "-j", *args]))

    if [link["ifname"] for link in ip("link")] != ["lo"] or ip("-4", "route", "show") or ip("-6", "route", "show"):
        raise SystemExit("Run in a private network namespace with only loopback")


def pinned(path, expected):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != expected:
        raise SystemExit(f"Pinned input differs: {path}")
    return digest


def wait_rpc(rpc, process):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"CLN exited during startup: {process.returncode}")
        try:
            return rpc.getinfo()
        except OSError:
            time.sleep(0.25)
    raise RuntimeError("CLN RPC startup timed out")


def verify_wallet_signature(tx, prevout):
    """Rebuild the one-input ALL digest without CLN or libwally."""
    def hash256(data):
        return hashlib.sha256(hashlib.sha256(data).digest()).digest()

    def sats(value):
        return int(Decimal(str(value)) * 100_000_000)

    vin = tx["vin"][0]
    signature, pubkey = map(bytes.fromhex, vin["txinwitness"])
    keyhash = subprocess.check_output(
        ["/usr/bin/openssl", "dgst", "-provider", "legacy", "-ripemd160", "-binary"],
        input=hashlib.sha256(pubkey).digest(), env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    assert prevout["scriptPubKey"]["hex"] == (b"\x00\x14" + keyhash).hex()
    assert signature[-1] == 0x41
    outpoint = bytes.fromhex(vin["txid"])[::-1] + struct.pack("<I", vin["vout"])
    sequence = struct.pack("<I", vin["sequence"])
    script_code = b"\x19\x76\xa9\x14" + keyhash + b"\x88\xac"
    outputs = b""
    for vout in tx["vout"]:
        script = bytes.fromhex(vout["scriptPubKey"]["hex"])
        assert len(script) < 253
        outputs += struct.pack("<Q", sats(vout["value"])) + bytes([len(script)]) + script
    preimage = (struct.pack("<I", tx["version"]) + hash256(outpoint) + hash256(sequence)
                + outpoint + script_code + struct.pack("<Q", sats(prevout["value"]))
                + sequence + hash256(outputs) + struct.pack("<I", tx["locktime"]))
    digest = hash256(preimage + b"\x41\x4f\x00\x00")
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pubkey)
    algorithm = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    public_key.verify(signature[:-1], digest, algorithm)
    try:
        public_key.verify(signature[:-1], hash256(preimage + b"\x01\x00\x00\x00"), algorithm)
    except InvalidSignature:
        return digest.hex()
    raise AssertionError("CLN wallet signature unexpectedly verifies in the Bitcoin digest domain")


def check_wallet(core, rpc, info):
    assert info["network"] == "btg-regtest" and info["num_peers"] == 0
    wallet_addr = rpc.newaddr()["bech32"]
    assert wallet_addr.startswith("btgrt1q")
    try:
        rpc.newaddr("p2tr")
    except RpcError as exc:
        taproot_rejection = exc.error
    else:
        raise AssertionError("BTG newaddr accepted unqualified Taproot")

    fixture_coinbase = core.call("getblock", [core.call("getblockhash", [1]), 2])["tx"][0]
    prevout = {
        "txid": fixture_coinbase["txid"], "vout": 0,
        "scriptPubKey": fixture_coinbase["vout"][0]["scriptPubKey"]["hex"],
        "amount": fixture_coinbase["vout"][0]["value"],
    }
    external = core.call("decodescript", ["0014" + "17" * 20])["address"]
    unsigned = core.call("createrawtransaction", [
        [{"txid": prevout["txid"], "vout": 0}],
        {wallet_addr: 0.01, external: round(prevout["amount"] - 0.0101, 8)},
    ])
    funding = core.call("signrawtransactionwithkey", [unsigned, [FIXTURE_KEY], [prevout], "ALL|FORKID"])
    assert funding["complete"]
    funding_id = core.call("sendrawtransaction", [funding["hex"]])
    funding_block = core.call("generatetoaddress", [1, external])[0]
    assert funding_id in core.call("getblock", [funding_block])["tx"]
    wait_for(lambda: any(o["txid"] == funding_id and o["status"] == "confirmed" for o in rpc.listfunds()["outputs"]),
             "CLN-confirmed wallet funding", 45)
    wallet_utxo = next(o for o in rpc.listfunds()["outputs"] if o["txid"] == funding_id)

    withdrawal = rpc.withdraw(external, 100_000, feerate="2000perkb", utxos=[f"{funding_id}:{wallet_utxo['output']}"])
    parsed = core.call("decoderawtransaction", [withdrawal["tx"]])
    assert parsed["txid"] == withdrawal["txid"] and len(parsed["vin"]) == 1
    assert parsed["vin"][0]["txid"] == funding_id and parsed["vin"][0]["vout"] == wallet_utxo["output"]
    witness = parsed["vin"][0]["txinwitness"]
    assert len(witness) == 2 and witness[0].endswith("41")
    assert len(parsed["vout"]) == 2 and all(out["scriptPubKey"]["type"] == "witness_v0_keyhash" for out in parsed["vout"])
    prevout = core.call("decoderawtransaction", [funding["hex"]])["vout"][wallet_utxo["output"]]
    digest = verify_wallet_signature(parsed, prevout)
    assert withdrawal["txid"] in core.call("getrawmempool")
    spend_block = core.call("generatetoaddress", [1, external])[0]
    observed = core.call("getblock", [spend_block, 2])["tx"]
    assert any(tx["txid"] == withdrawal["txid"] and tx["hex"] == withdrawal["tx"] for tx in observed)
    return {
        "cln_network": info["network"], "cln_version": info["version"], "wallet_address": wallet_addr,
        "taproot_rejection": taproot_rejection, "funding_transaction": funding["hex"], "funding_block": funding_block,
        "withdrawal": withdrawal, "withdrawal_block": spend_block,
        "withdrawal_forkid_digest": digest,
        "withdrawal_block_hex": core.call("getblock", [spend_block, False]),
    }


def start_cln(command, log_path):
    with log_path.open("wb") as log:
        return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)


def check_live_guard(core, process, log_path):
    fork_block = core.call("getblockhash", [2000])
    original_tip = core.call("getbestblockhash")
    original_height = core.call("getblockcount")
    core.call("invalidateblock", [fork_block])
    below_height = core.call("getblockcount")
    assert below_height == 1999
    exit_code = process.wait(timeout=45)
    log_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    diagnostic = next(line for line in log_lines if "bad response to getrawblockbyheight" in line
                      and BELOW_FORK in line)
    assert exit_code != 0
    core.call("reconsiderblock", [fork_block])
    assert core.call("getbestblockhash") == original_tip
    return {
        "fork_block": fork_block,
        "below_height": below_height,
        "shutdown_exit": exit_code,
        "diagnostic": diagnostic,
        "restored_tip": original_tip,
        "restored_height": original_height,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lightningd", type=Path, required=True)
    parser.add_argument("--cln-sha256", required=True)
    parser.add_argument("--check-live-guard", action="store_true")
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    require_namespace()
    if args.evidence.exists() or args.evidence.is_symlink():
        raise SystemExit("Evidence destination must be fresh")
    lightningd = args.lightningd.resolve(strict=True)
    cln_pin = pinned(lightningd, args.cln_sha256)
    daemon = ROOT / "build/core-31.1/bitcoind"
    cli = ROOT / "build/core-31.1/bitcoin-cli"
    fixture = ROOT / "build/fixtures/btg21-regtest-0-2056.dat"
    core_pin = pinned(daemon, "65a606a77ff19db61ca0eb49e4923b9b3f2d803d89ead06457f770da0db003f0")
    pinned(cli, "292b60a7a63fcb93fa0a8a92f632894be44486bfcc769ea230ba349f12aa3881")
    pinned(fixture, "4e0c4165cf373315e25fb2b8ab015070eeced2a4be884e74b7598d932b94f8e0")

    scratch = Path(tempfile.mkdtemp(prefix="btg-core-lightning-wallet."))
    print(f"Test directory {scratch}", flush=True)
    core = Node("regtest-a", "regtest", scratch / "core", daemon, cli, scratch, loadblock=fixture)
    cln_dir = scratch / "cln"
    cln_dir.mkdir()
    rpc = LightningRpc(str(cln_dir / "btg-regtest/lightning-rpc"))
    process = None
    try:
        core.start()
        wait_for(lambda: core.call("getbestblockhash") == FIXTURE_TIP, "fixture tip", 120)
        sink = core.call("decodescript", ["0014" + "18" * 20])["address"]
        core.call("generatetoaddress", [1, sink])
        assert not core.call("getblockchaininfo")["initialblockdownload"]
        command = [
            str(lightningd), "--developer", "--dev-bitcoind-poll=1", "--network=btg-regtest",
            f"--lightning-dir={cln_dir}", "--bind-addr=127.0.0.1:29900", "--disable-dns",
            f"--bitcoin-cli={cli}", f"--bitcoin-datadir={core.datadir}",
            "--bitcoin-rpcconnect=127.0.0.1", f"--bitcoin-rpcport={core.rpcport}",
        ]
        log_path = scratch / "lightningd.log"
        process = start_cln(command, log_path)
        info = wait_rpc(rpc, process)
        wait_for(lambda: rpc.getinfo()["blockheight"] == core.call("getblockcount"), "CLN Core sync", 45)
        result = check_wallet(core, rpc, info)
        if args.check_live_guard:
            result["live_guard"] = check_live_guard(core, process, log_path)
            process = start_cln(command, scratch / "lightningd-restart.log")
            restarted = wait_rpc(rpc, process)
            assert restarted["id"] == info["id"] and restarted["network"] == info["network"]
            wait_for(lambda: rpc.getinfo()["blockheight"] == result["live_guard"]["restored_height"],
                     "CLN resync to restored fork tip", 45)
            result["live_guard"]["restored_node_id"] = restarted["id"]
    finally:
        try:
            if process is not None and process.poll() is None:
                try:
                    rpc.stop()
                except (OSError, RpcError):
                    process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    process.wait(timeout=5)
        finally:
            core.stop()
    assert process.returncode == 0 and core.proc.returncode == 0
    assert not (core.datadir / "regtest/.cookie").exists()
    result.update(status="PASS", core_sha256=core_pin, lightningd_sha256=cln_pin, exits={"core": 0, "cln": 0})
    with args.evidence.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(f"PASS: Core confirmed CLN withdrawal {result['withdrawal']['txid']}")


if __name__ == "__main__":
    main()
