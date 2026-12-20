#!/usr/bin/env python3
"""Verify signature domains in Core-confirmed BTG transactions."""
import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess

if not __debug__:
    raise SystemExit("Qualification requires Python assertions. Disable -O and PYTHONOPTIMIZE.")

from bitcoin.core import CTransaction, b2lx
from bitcoin.core.script import CScript, OP_CODESEPARATOR, RawSignatureHash, SIGHASH_ALL
from bitcoin.core.serialize import VarIntSerializer
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash160(data):
    return subprocess.check_output(
        ["/usr/bin/openssl", "dgst", "-provider", "legacy", "-ripemd160", "-binary"],
        input=hashlib.sha256(data).digest(), env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )


def pushes(script):
    return [data for _, data, _ in CScript(script).raw_iter() if data]


def is_signature(item):
    if not 9 <= len(item) <= 73 or item[0] != 0x30:
        return False
    try:
        utils.decode_dss_signature(item[:-1])
    except ValueError:
        return False
    return True


def keys_and_signatures(script, script_sig, witness):
    if script[:2] == b"\x00\x14" and len(script) == 22:
        sig, key = witness
        assert not script_sig and hash160(key) == script[2:]
        return b"\x76\xa9\x14" + script[2:] + b"\x88\xac", [key], [sig]
    if script[:2] == b"\x00\x20" and len(script) == 34:
        *items, witness_script = witness
        assert not script_sig and hashlib.sha256(witness_script).digest() == script[2:]
        assert all(opcode != OP_CODESEPARATOR for opcode, _, _ in CScript(witness_script).raw_iter())
        key_candidates = pushes(witness_script) + items
        keys = [item for item in key_candidates if len(item) == 33 and item[0] in (2, 3)]
        sigs = [item for item in items if is_signature(item)]
        assert keys and sigs
        return witness_script, list(dict.fromkeys(keys)), sigs
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[-2:] == b"\x88\xac":
        sig, key = pushes(script_sig)
        assert not witness and hash160(key) == script[3:-2]
        return script, [key], [sig]
    raise ValueError(f"Unqualified previous output script {script.hex()}")


def preimage(tx, index, script_code, amount):
    txin = tx.vin[index]
    sequences = b"".join(struct.pack("<I", v.nSequence) for v in tx.vin)
    return (
        struct.pack("<i", tx.nVersion)
        + hash256(b"".join(v.prevout.serialize() for v in tx.vin))
        + hash256(sequences)
        + txin.prevout.serialize()
        + VarIntSerializer.serialize(len(script_code))
        + script_code
        + struct.pack("<QI", amount, txin.nSequence)
        + hash256(b"".join(v.serialize() for v in tx.vout))
        + struct.pack("<I", tx.nLockTime)
    )


def verifies(key, sig, digest):
    try:
        key.verify(sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except InvalidSignature:
        return False
    return True


def verify_transaction(tx, prev_transactions):
    previous = {prev.GetTxid(): prev for prev in prev_transactions}
    findings = []
    for index, txin in enumerate(tx.vin):
        prev = previous[txin.prevout.hash].vout[txin.prevout.n]
        witness = [] if tx.wit.is_null() else tx.wit.vtxinwit[index].scriptWitness.stack
        script, keys, signatures = keys_and_signatures(prev.scriptPubKey, txin.scriptSig, witness)
        frame = preimage(tx, index, script, prev.nValue)
        digest = hash256(frame + struct.pack("<I", 0x4F41))
        if txin.scriptSig:
            bitcoin_digest, error = RawSignatureHash(CScript(script), tx, index, SIGHASH_ALL)
            assert error is None
        else:
            bitcoin_digest = hash256(frame + struct.pack("<I", SIGHASH_ALL))
        controls = [
            bitcoin_digest,
            hash256(frame + struct.pack("<I", 0x4E41)),
            hash256(preimage(tx, index, script, prev.nValue + 1) + struct.pack("<I", 0x4F41)),
        ]
        matched = []
        for signature in signatures:
            assert signature[-1] == 0x41
            der = signature[:-1]
            utils.decode_dss_signature(der)
            pubkey_matches = []
            for public in keys:
                key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public)
                if verifies(key, der, digest):
                    assert not any(verifies(key, der, control) for control in controls)
                    pubkey_matches.append(public.hex())
            assert len(pubkey_matches) == 1
            matched.append(pubkey_matches[0])
        findings.append({
            "input": index,
            "prevout": f"{b2lx(txin.prevout.hash)}:{txin.prevout.n}",
            "amount_sat": prev.nValue,
            "digest": digest.hex(),
            "signing_pubkeys": matched,
            "rejected_digest_controls": ["Bitcoin ALL", "ForkID 78", "previous amount plus 1 sat"],
        })
    return {"txid": b2lx(tx.GetTxid()), "inputs": findings}


def read_transaction(path):
    return CTransaction.deserialize(bytes.fromhex(path.read_text(encoding="ascii").strip()))


def confirm_transaction(tx, path):
    block = bytes.fromhex(path.read_text(encoding="ascii").strip())
    height, = struct.unpack_from("<I", block, 68)
    assert height >= 2001 and block[140] == 68
    header_size = 209
    stream = BytesIO(block)
    stream.seek(header_size)
    expected = tx.serialize()
    matches = 0
    for _ in range(VarIntSerializer.stream_deserialize(stream)):
        start = stream.tell()
        CTransaction.stream_deserialize(stream)
        matches += block[start:stream.tell()] == expected
    assert matches == 1 and stream.tell() == len(block)
    return {"height": height, "blockhash": b2lx(hash256(block[:header_size]))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transaction", type=Path)
    parser.add_argument("previous_transactions", nargs="+", type=Path)
    parser.add_argument("--confirming-block", type=Path)
    args = parser.parse_args()
    tx = read_transaction(args.transaction)
    result = verify_transaction(tx, [read_transaction(path) for path in args.previous_transactions])
    if args.confirming_block:
        result["confirmation"] = confirm_transaction(tx, args.confirming_block)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
