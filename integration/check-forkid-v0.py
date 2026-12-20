#!/usr/bin/env python3
"""Sign independent synthetic v0 vectors and verify them with pinned BTG Core."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

if not __debug__:
    raise SystemExit("Qualification requires Python assertions. Disable -O and PYTHONOPTIMIZE.")

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parent))
from core_environment.qualify import Node, wait_for

ROOT = Path(__file__).resolve().parents[1]
SATOSHIS = 100_000_000
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
FIXTURE_KEY = "cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW"
TIP = "0748f4f8560d29c4f9d316af0e1544cc7d3999444600b473e22e8c614ce5911e"


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash160(data):
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()


def compact_bytes(data):
    # This oracle uses only short scripts, keys, and DER signatures.
    assert len(data) < 253
    return bytes([len(data)]) + data


def compressed_pubkey(key):
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )


def sign_digest(key, digest):
    algorithm = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    r, s = utils.decode_dss_signature(key.sign(digest, algorithm))
    low_s_signature = utils.encode_dss_signature(r, min(s, SECP256K1_ORDER - s))
    key.public_key().verify(low_s_signature, digest, algorithm)
    return low_s_signature


def witness_vector(prev_txid, vout, prev_script, script_code, output_script, keys, stack_tail):
    outpoint = bytes.fromhex(prev_txid)[::-1] + struct.pack("<I", vout)
    version = struct.pack("<I", 2)
    sequence = struct.pack("<I", 0xFFFFFFFD)
    locktime = struct.pack("<I", 0)
    output = struct.pack("<Q", SATOSHIS - 10_000) + compact_bytes(output_script)
    inputs = b"\x01" + outpoint + b"\x00" + sequence
    outputs = b"\x01" + output
    unsigned = version + inputs + outputs + locktime

    def variant(word, suffix, amount=SATOSHIS):
        # BIP143 SIGHASH_ALL with one input, before assembling the witness.
        preimage = (version + hash256(outpoint) + hash256(sequence) + outpoint
                    + compact_bytes(script_code) + struct.pack("<Q", amount) + sequence
                    + hash256(output) + locktime + struct.pack("<I", word))
        digest = hash256(preimage)
        signatures = [sign_digest(key, digest) + bytes([suffix]) for key in keys]
        stack = signatures + stack_tail
        if len(keys) == 2:
            stack.insert(0, b"")
        witness = bytes([len(stack)]) + b"".join(map(compact_bytes, stack))
        raw = version + b"\x00\x01" + inputs + outputs + witness + locktime
        return {"preimage": preimage.hex(), "digest": digest.hex(), "transaction": raw.hex()}, signatures

    positive, signatures = variant(0x4F41, 0x41)
    # BIP174 PSBTv0. The full ForkID word belongs only in the signature digest.
    unsigned_kv = b"\x01\x00" + compact_bytes(unsigned)
    utxo = struct.pack("<Q", SATOSHIS) + compact_bytes(prev_script)
    input_map = b"\x01\x01" + compact_bytes(utxo)
    for key, signature in zip(keys, signatures):
        input_map += compact_bytes(b"\x02" + compressed_pubkey(key)) + compact_bytes(signature)
    input_map += b"\x01\x03\x04" + struct.pack("<I", 0x41)
    if len(keys) == 2:
        input_map += b"\x01\x05" + compact_bytes(script_code)
    positive["psbt"] = base64.b64encode(b"psbt\xff" + unsigned_kv + b"\x00" + input_map + b"\x00\x00").decode()

    return {
        "prevout": {"txid": prev_txid, "vout": vout, "sats": SATOSHIS},
        "script_code": script_code.hex(),
        "unsigned": unsigned.hex(),
        "forkid_79": positive,
        "bitcoin": variant(0x01, 0x01)[0],
        "bitcoin_digest_with_forkid_suffix": variant(0x01, 0x41)[0],
        "wrong_forkid": variant(0x4E41, 0x41)[0],
        "wrong_amount": variant(0x4F41, 0x41, SATOSHIS + 1)[0],
    }


def ip_json(*args):
    return json.loads(subprocess.check_output(["/usr/sbin/ip", "-j", *args]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    if [link["ifname"] for link in ip_json("link")] != ["lo"] or any(
        ip_json(family, "route", "show") for family in ("-4", "-6")
    ):
        raise SystemExit("Run in a private network namespace with only loopback")
    if args.evidence.exists() or args.evidence.is_symlink():
        raise SystemExit("Evidence destination must be fresh")
    daemon = ROOT / "build/core-31.1/bitcoind"
    cli = ROOT / "build/core-31.1/bitcoin-cli"
    fixture = ROOT / "build/fixtures/btg21-regtest-0-2056.dat"
    pins = {
        daemon: "65a606a77ff19db61ca0eb49e4923b9b3f2d803d89ead06457f770da0db003f0",
        cli: "292b60a7a63fcb93fa0a8a92f632894be44486bfcc769ea230ba349f12aa3881",
        fixture: "4e0c4165cf373315e25fb2b8ab015070eeced2a4be884e74b7598d932b94f8e0",
    }
    for file, expected in pins.items():
        if hashlib.sha256(file.read_bytes()).hexdigest() != expected:
            raise SystemExit(f"Pinned test input changed: {file}")

    # Small fixed scalars are public synthetic fixtures used only here.
    key_a, key_b, key_change = [ec.derive_private_key(value, ec.SECP256K1()) for value in (31, 79, 101)]
    a_pub, b_pub, change_pub = map(compressed_pubkey, (key_a, key_b, key_change))
    p2wpkh = b"\x00\x14" + hash160(a_pub)
    multisig = b"\x52" + compact_bytes(a_pub) + compact_bytes(b_pub) + b"\x52\xae"
    p2wsh = b"\x00\x20" + hashlib.sha256(multisig).digest()
    change = b"\x00\x14" + hash160(change_pub)

    scratch = Path(tempfile.mkdtemp(prefix="btg-core-lightning-forkid-v0."))
    node = Node("regtest-a", "regtest", scratch / "node", daemon, cli, scratch, loadblock=fixture)
    print(f"Test directory {scratch}", flush=True)
    try:
        node.start()
        wait_for(lambda: node.call("getblockchaininfo")["bestblockhash"] == TIP, "fixture tip", 120)
        assert node.call("getpeerinfo") == []
        coinbase = node.call("getblock", [node.call("getblockhash", [1]), 2])["tx"][0]
        funding_prevout = {
            "txid": coinbase["txid"], "vout": 0,
            "scriptPubKey": coinbase["vout"][0]["scriptPubKey"]["hex"],
            "amount": coinbase["vout"][0]["value"],
        }
        addresses = [node.call("decodescript", [script.hex()])["address"] for script in (p2wpkh, p2wsh, change)]
        unsigned = node.call("createrawtransaction", [
            [{"txid": funding_prevout["txid"], "vout": 0}],
            {addresses[0]: 1, addresses[1]: 1, addresses[2]: round(funding_prevout["amount"] - 2.0001, 8)},
        ])
        funding = node.call("signrawtransactionwithkey", [unsigned, [FIXTURE_KEY], [funding_prevout], "ALL|FORKID"])
        assert funding["complete"]
        funding_txid = node.call("sendrawtransaction", [funding["hex"]])
        funding_block = node.call("generatetoaddress", [1, addresses[2]])[0]
        assert funding_txid in node.call("getblock", [funding_block])["tx"]
        decoded = node.call("decoderawtransaction", [funding["hex"]])
        positions = {entry["scriptPubKey"]["hex"]: entry["n"] for entry in decoded["vout"]}
        vectors = {
            "p2wpkh": witness_vector(funding_txid, positions[p2wpkh.hex()], p2wpkh,
                                     b"\x76\xa9\x14" + hash160(a_pub) + b"\x88\xac",
                                     change, [key_a], [a_pub]),
            "p2wsh_2_of_2": witness_vector(funding_txid, positions[p2wsh.hex()], p2wsh,
                                          multisig, change, [key_a, key_b], [multisig]),
        }
        confirmed = []
        controls = ("bitcoin", "bitcoin_digest_with_forkid_suffix", "wrong_forkid", "wrong_amount")
        for vector in vectors.values():
            positive = vector["forkid_79"]
            decoded_psbt = node.call("decodepsbt", [positive["psbt"]])
            finalized_psbt = node.call("finalizepsbt", [positive["psbt"]])
            assert decoded_psbt["inputs"][0]["sighash"] == "ALL|FORKID"
            assert finalized_psbt["complete"] and finalized_psbt["hex"] == positive["transaction"]
            positive["core_psbt_input"] = decoded_psbt["inputs"][0]
            positive["core_psbt_finalized"] = True
            for label in ("forkid_79", *controls):
                entry = vector[label]
                verdict = node.call("testmempoolaccept", [[entry["transaction"]]])[0]
                assert verdict["allowed"] == (label == "forkid_79"), (label, verdict)
                if label in controls:
                    reason = (verdict.get("reject-details", "") + " " + verdict.get("reject-reason", "")).lower()
                    assert "script-verify" in reason or "signature" in reason, (label, verdict)
                entry["core_mempool_result"] = verdict
            confirmed.append(node.call("sendrawtransaction", [vector["forkid_79"]["transaction"]]))
        block = node.call("generatetoaddress", [1, addresses[2]])[0]
        raw_block = node.call("getblock", [block, False])
        observed = {tx["txid"]: tx["hex"] for tx in node.call("getblock", [block, 2])["tx"]}
        for txid, vector in zip(confirmed, vectors.values()):
            assert observed[txid] == vector["forkid_79"]["transaction"]
    finally:
        node.stop()
    assert node.proc.returncode == 0 and not (node.datadir / "regtest/.cookie").exists()
    result = {
        "status": "PASS", "fixture_tip": TIP, "signing_provider": f"cryptography {cryptography.__version__}",
        "core_sha256": pins[daemon], "funding_txid": funding_txid, "funding_transaction": funding["hex"],
        "funding_block": funding_block, "confirmed_block": block, "confirmed_block_hex": raw_block,
        "confirmed_txids": confirmed,
        "core_exit": node.proc.returncode, "vectors": vectors,
    }
    with args.evidence.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(f"PASS: mined two independently signed ForkID-79 v0 spends in {block}, eight negative controls rejected")


if __name__ == "__main__":
    main()
