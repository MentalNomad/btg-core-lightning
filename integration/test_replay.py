"""Offline replay guard checks using the recorded CLN and LND channel views."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock


HERE = Path(__file__).resolve().parent
mixed = runpy.run_path(str(HERE / "check-cln-lnd.py"))
pair = mixed["pair"]
events = json.loads((HERE.parent / "evidence/cln-lnd/run-08/summary.json").read_text())["events"]
views = events["active_channel_views"]


class ReplayChecks(unittest.TestCase):
    def test_private_static_remote_key(self):
        for bits in ([12], [12, 46]):
            pair.require_private_srk(views["cln"], {"private": True, "channel_type": {"bits": bits}})
        for bits in ([], [12, 12], [12, 20], [12, 22], [12, 28], [12, 50], [12, 999]):
            with self.subTest(bits=bits), self.assertRaises(RuntimeError):
                pair.require_private_srk(views["cln"], {"private": True, "channel_type": {"bits": bits}})
        with self.assertRaises(RuntimeError):
            pair.require_private_srk(dict(views["cln"], private=False))

    def test_mixed_outpoint_and_type(self):
        funding = events["funding"]
        point = funding["txid"] + ":0"
        check = mixed["require_mixed_channel"]
        check(views["cln"], views["lnd"], funding["channel_id"], point)
        for change in (dict(active=False), dict(private=False), dict(channel_point=point + "1"),
                       dict(commitment_type="ANCHORS")):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                check(views["cln"], dict(views["lnd"], **change), funding["channel_id"], point)
        with self.assertRaises(RuntimeError):
            check(dict(views["cln"], funding_outnum=1), views["lnd"], funding["channel_id"], point)

    def test_graph_policy(self):
        edge = views["lnd_graph_edge"]
        lnd = Mock()
        lnd.request.return_value = edge
        self.assertEqual(mixed["enabled_edge"](lnd, views["lnd"]), edge)
        lnd.request.assert_called_once_with("/v1/graph/edge/" + views["lnd"]["chan_id"])
        for change in (dict(channel_id="0"), dict(chan_point="other:0"), dict(node1_policy=None),
                       dict(node2_policy={}), dict(node1_policy={"disabled": True}),
                       dict(node2_policy={"disabled": True})):
            with self.subTest(change=change):
                lnd.request.return_value = dict(edge, **change)
                self.assertIsNone(mixed["enabled_edge"](lnd, views["lnd"]))

    def test_manifest_and_daemon(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            daemon = root / "usr/local/bin/lightningd"
            daemon.parent.mkdir(parents=True)
            daemon.touch()
            manifest = root / "files.sha256"
            for text in ("", f"{pair.sha256(daemon)}  ./usr/local/bin/lightningd\n"):
                manifest.write_text(text)
                with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                    pair.verify_manifest(root, manifest, daemon)
            with self.assertRaisesRegex(RuntimeError, "verified installation"):
                pair.verify_manifest(root, manifest, root / "another-daemon")

    def test_virtual_environment(self):
        active = Path(sys.executable)
        self.assertEqual(pair.pyln_launcher(active), active)
        with tempfile.TemporaryDirectory() as temp:
            other = Path(temp) / "python"
            other.symlink_to(active)
            with self.assertRaises(RuntimeError):
                pair.pyln_launcher(other)

    def test_assertion_dependent_probes(self):
        for name in ("forkid-v0", "cln-wallet", "native-scb", "transaction-witnesses"):
            script = HERE / f"check-{name}.py"
            for flags in (["-O"], []):
                with self.subTest(name=name, flags=flags):
                    env = dict(os.environ, PYTHONOPTIMIZE="" if flags else "1")
                    result = subprocess.run([sys.executable, "-B", *flags, script], env=env,
                                            text=True, capture_output=True, timeout=15)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("requires Python assertions", result.stderr)


if __name__ == "__main__":
    unittest.main()
