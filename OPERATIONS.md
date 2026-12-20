# Operating the isolated BTG CLN candidate

Use a private WSL Ubuntu 22.04 amd64 lab with synthetic regtest funds. Each invocation owns its own Linux namespace and data directories. Only use project-owned copies of the pinned runtime inputs (local lab reference; not included). Leave other projects and services untouched.

## Restore and build

Start PowerShell at this checkout's root. The WSL account needs permission to create a network namespace and bring up loopback. The following input directories are ignored by Git. For a new worktree, stage verified copies under the same relative paths.

| Directory | Offline inputs |
| --- | --- |
| `build/source-dependencies/` | [Upstream and dependency bundles](integration/cln-source-bundles.sha256) and `candidate-guard-01.bundle` |
| `build/tools/` | [Build packages](integration/cln-build-packages.sha256) in `debs/` and [uv wheel and cache](integration/cln-test-tools.sha256) in `tools/` |
| `build/core-31.1/`, `build/fixtures/` | `bitcoind`, `bitcoin-cli`, synthetic `btg21-regtest-0-2056.dat` and its `manifest.json` |
| `build/core-0.21.3/`, `build/lnd-build38/` | Mixed replay uses `bgoldd`, `bgold-cli`, `lnd` and `lncli` |
| `artifacts/candidate-02/` | For replay without rebuilding, use the frozen archive and `files.sha256` |

Use the toolchain in the build receipt (local lab reference; not included). Never point an exercise at an existing wallet or service.

```powershell
wsl.exe -d Ubuntu-22.04 --cd "$PWD" --exec unshare --net -- bash
```

Inside the namespace, bring up loopback and check the interfaces and routes.

```bash
set -euo pipefail
umask 077
ulimit -c 0
ip link set lo up
test "$(ip -brief link | awk '{print $1}')" = lo
test -z "$(ip -4 route show)"
test -z "$(ip -6 route show)"
root=$PWD
test -f "$root/integration/prepare-cln-source.sh"
test -f "$root/build/source-dependencies/candidate-guard-01.bundle"
mkdir -p "$root/artifacts" "$root/run"
replay=$(mktemp -d "$root/run/replay.XXXXXXXX")
echo "$replay"
```

The release tag `v26.06.10` peels to `e8b1609e67575036bd80aec32605e830f8f651cc`. The restore script checks the local upstream source bundle, tag and recursive dependency commits. The build script verifies the exact checkout and local packages and writes a Linux tarball and executable manifest. Use a fresh artifact directory for each build. Upstream baseline (local lab reference; not included)

```bash
revision=c735eb43463de53ce7464a96c505e5183aef5066
bundle=$root/build/source-dependencies/candidate-guard-01.bundle
printf '%s  %s\n' 9e620e72ce35d80ac7a937feeecf0a0e8fe24ec8434286f372722ccc72855c38 "$bundle" | sha256sum -c
source_dir=$(bash "$root/integration/prepare-cln-source.sh" "$revision" "$bundle")
```

For a fresh rebuild run the next block. For the retained archive skip it and set `package=$root/artifacts/candidate-02`.

```bash
package=$(mktemp -d "$root/artifacts/rebuild.XXXXXXXX")/package
bash "$root/integration/build-cln.sh" "$source_dir" "$revision" "$package"
```

## Verify and extract candidate-02

Check the archive and manifest against the independent candidate receipt (local lab reference; not included) before unpacking. Only continue for the exact candidate. Expect `v26.06.10-7-gc735eb4`.

```bash
(cd "$package" && sha256sum -c <<'PINS'
afedbfa5e0a605e679ed91cfc9962e472b96b7886fdb7a2c63a75fdda1a19bf2  btg-core-lightning-linux-amd64.tar.gz
58c2f65ce402c592459cac82e0d04a7fe4b8ce72496a1ad54d58614bd53663db  files.sha256
PINS
)
install=$(mktemp -d /tmp/btg-core-lightning-install.XXXXXXXX)
tar -xzf "$package/btg-core-lightning-linux-amd64.tar.gz" -C "$install"
(cd "$install" && sha256sum -c "$package/files.sha256")
lightningd=$install/usr/local/bin/lightningd
"$lightningd" --version
```

The build uses the upstream `--disable-rust` option and SQLite. Keep the package tree intact so the daemon finds the matching subdaemons and built-in plugins. For the probes, follow Offline replay (local lab reference; not included) in this shell to set `test_python`. Keep Python assertions enabled.

On a busy host the 30-second Core startup or fixture waits can expire. If the Linux memory-backed filesystem has enough headroom, use `export TMPDIR=$(mktemp -d /dev/shm/btg.XXXXXXXX)` for disposable node data before startup and automated replays. Use short paths for Unix sockets and keep permanent backups outside temporary storage. The exact H2056 tip check still applies.

## Start an isolated chain and node

The project probes use BTG Core 31.1, a synthetic block fixture through height 2056, and explicit loopback endpoints. Use the packaged `bcli` backend with its Core 31.1 binary, CLI and cookie directory. For a manual session, start Core in a fresh Linux directory with its P2P listener and discovery disabled. Use the harness's pinned command for automated runs. Runtime pins (local lab reference; not included), [Core launcher](integration/core_environment/qualify.py)

```bash
lab=$(mktemp -d "${TMPDIR:-/tmp}/btg-operator.XXXXXXXX")
(cd "$root" && sha256sum -c <<'PINS'
65a606a77ff19db61ca0eb49e4923b9b3f2d803d89ead06457f770da0db003f0  build/core-31.1/bitcoind
292b60a7a63fcb93fa0a8a92f632894be44486bfcc769ea230ba349f12aa3881  build/core-31.1/bitcoin-cli
4e0c4165cf373315e25fb2b8ab015070eeced2a4be884e74b7598d932b94f8e0  build/fixtures/btg21-regtest-0-2056.dat
PINS
)
mkdir "$lab/core" "$lab/cln"
core=$root/build/core-31.1
"$core/bitcoind" -regtest -server=1 -daemon=0 -printtoconsole=1 \
  -datadir="$lab/core" -loadblock="$root/build/fixtures/btg21-regtest-0-2056.dat" \
  -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport=29834 \
  -listen=0 -connect=0 -dnsseed=0 -fixedseeds=0 -discover=0 \
  -listenonion=0 -natpmp=0 -checkblockindex=0 -par=2 >"$lab/core.log" 2>&1 &
core_pid=$!

core_rpc() {
  "$core/bitcoin-cli" -regtest -datadir="$lab/core" -rpcconnect=127.0.0.1 -rpcport=29834 "$@"
}
core_rpc -rpcwait -rpcwaittimeout=120 getblockchaininfo
tip=0748f4f8560d29c4f9d316af0e1544cc7d3999444600b473e22e8c614ce5911e
for attempt in {1..180}; do
  if [[ $(core_rpc getbestblockhash) == "$tip" ]]; then break; fi
  sleep 1
done
test "$(core_rpc getbestblockhash)" = "$tip"
test "$(core_rpc getblockcount)" = 2056
```

Once the exact fixture tip passes, mine one block to a synthetic v0 address so the tip is fresh, then check the reported chain and sync state.

```bash
sink=$(core_rpc decodescript "00141818181818181818181818181818181818181818" | python3 -c 'import json,sys; print(json.load(sys.stdin)["address"])')
core_rpc generatetoaddress 1 "$sink"
core_rpc getblockchaininfo
"$lightningd" --network=btg-regtest --lightning-dir="$lab/cln" \
  --bind-addr=127.0.0.1:29900 --disable-dns --bitcoin-cli="$core/bitcoin-cli" \
  --bitcoin-datadir="$lab/core" --bitcoin-rpcconnect=127.0.0.1 --bitcoin-rpcport=29834 \
  >"$lab/cln.log" 2>&1 &
cln_pid=$!

cln_rpc() {
  "$install/usr/local/bin/lightning-cli" --network=btg-regtest --lightning-dir="$lab/cln" "$@"
}
cln_synced() {
  cln_rpc getinfo 2>/dev/null | python3 -c 'import json,sys
text = sys.stdin.read()
info = json.loads(text) if text else {}
sys.exit(0 if info.get("network") == "btg-regtest" and info.get("blockheight") == 2057 else 1)'
}
for attempt in {1..90}; do
  if cln_synced; then break; fi
  kill -0 "$cln_pid"
  sleep 1
done
cln_synced
cln_rpc getinfo
```

The readiness check requires `btg-regtest` at H2057. On failure inspect `$lab/core.log` and `$lab/cln.log` and stop the owned nodes before retrying. Peer addresses are explicit `node_id@127.0.0.1:port` endpoints in this namespace. Use distinct CLN directories and ports for additional nodes. The candidate uses SegWit v0 and static-remote-key channels. Keep the feature defaults and packaged backend for qualification.

For an orderly shutdown, stop each CLN process by its own RPC and wait for it to exit. Then stop Core and wait for it.

```bash
cln_rpc stop
wait "$cln_pid"
core_rpc stop
wait "$core_pid"
```

## Backend rollback

The backend checks BTG Core identity and the fork-boundary blocks at startup. On ordinary polling and broadcast it checks the current height. If Core reports a height below 2001, the backend rejects the call and CLN stops. A failed backend RPC can also stop CLN. Restore the pinned Core backend and verify the intended post-fork chain before reopening the original CLN data directory. Compare the node ID and height with the pre-stop values. Core and CLN state should remain in their owned directories for this restart. The height check and the subsequent Core RPC are separate operations.

## Replay the wallet and two-CLN probes

Use the verified `package`, `install`, `lightningd`, `replay` and locked `test_python` from the preceding steps. Each probe starts in its own fresh namespace, including when replaying both from the same shell. The commands verify the executables, create fresh nodes, mine synthetic transactions and stop the processes they started. Pick a new evidence destination on each replay. Offline test environment (local lab reference; not included)

```bash
cln_sha=9a67604a53476e09014474aab797bd50337e90ff0386831c7ec31003332fea0d
isolated() {
  unshare --net -- bash -c 'set -eu; umask 077; ulimit -c 0; ip link set lo up; exec "$@"' _ "$@"
}
isolated "$test_python" -B "$root/integration/check-cln-wallet.py" \
  --lightningd "$lightningd" --cln-sha256 "$cln_sha" --check-live-guard \
  "$replay/wallet.json"
isolated "$test_python" -B "$root/integration/check-cln-pair.py" \
  --lightningd "$lightningd" --install-root "$install" --cln-sha256 "$cln_sha" \
  --manifest "$package/files.sha256" --pyln-python "$test_python" \
  --evidence "$replay/pair/summary.json"
```

Use the same helper for the Core vectors and held HTLC timeout. The plugin runs under the selected virtual environment. The receiver is deliberately stopped during the hook. A successful run confirms the timeout and delayed sweep.

```bash
isolated python3 -I -B "$root/integration/check-forkid-v0.py" "$replay/vectors.json"
isolated "$test_python" -B "$root/integration/check-cln-held-htlc-timeout.py" \
  --lightningd "$lightningd" --install-root "$install" --manifest "$package/files.sha256" \
  --pyln-python "$test_python" --hold-plugin "$source_dir/tests/plugins/hold_htlcs.py" \
  --evidence "$replay/timeout/summary.json"
```

The command below rechecks both signatures on the saved unilateral commitment. It rebuilds the ForkID digest from the raw prevout, checks three wrong digest domains, and checks the exact signed transaction against the raw confirming block.

```bash
pair=$root/evidence/cln-pair/candidate-02
"$test_python" -B "$root/integration/check-transaction-witnesses.py" \
  "$pair/force-close.hex" "$pair/force-close-input-0-prevtx.hex" \
  --confirming-block "$pair/force-close-block.hex"
```

## Native static backup and recovery

For the severe-loss case, keep CLN's `hsm_secret` and the output of `staticbackup` in private storage. Capture the backup after channel funding and refresh it when channel inventory changes. Record the expected node ID, funding outpoint, and private peer endpoint separately. With the manual node running, use the existing `cln_rpc` helper.

```bash
umask 077
backup=$(mktemp -d /tmp/btg-core-lightning-backup.XXXXXXXX)
install -m 0400 "$lab/cln/btg-regtest/hsm_secret" "$backup/hsm_secret"
cln_rpc staticbackup > "$backup/staticbackup.json"
chmod 0400 "$backup/staticbackup.json"
```

For a recovery exercise, stop the original CLN, then create a fresh CLN directory and install only its preserved identity before starting. Leave the original directory intact. Use the same candidate, chain and loopback endpoint settings. Compare the recovered node ID with the original and wait for its backend height to catch up. Then submit the saved SCB through the recovered node's socket.

```bash
recovered=$lab/recovered
mkdir -m 0700 -p "$recovered/btg-regtest"
install -m 0400 "$backup/hsm_secret" "$recovered/btg-regtest/hsm_secret"
# Start CLN as above with --lightning-dir="$recovered" after the original has stopped.
"$test_python" -B - "$recovered/btg-regtest/lightning-rpc" "$backup/staticbackup.json" <<'PY'
import json
from pathlib import Path
import sys

from pyln.client import LightningRpc

rpc = LightningRpc(sys.argv[1])
scb = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))["scb"]
print(rpc.recoverchannel(scb))
PY
```

Check the returned stubs against the expected channel IDs and reconnect to the original channel peer using its explicit loopback address. CLN's `recoverchannel` asks the peer to force-close and recovers eligible funds on-chain. It depends on the peer responding. Monitor the exact funding spend and the recovered wallet output. In the isolated recovery run, CLN recognized its remote output when the peer commitment confirmed and allowed withdrawal after one additional block. Preserve the backup and identity in private storage. Native SCB test evidence (local lab reference; not included)

To replay native SCB recovery with the verified package and a fresh synthetic wallet, use the same `isolated`, `test_python`, `install` and `package` variables from the wallet replay.

```bash
isolated "$test_python" -B "$root/integration/check-native-scb.py" \
  "$install" "$package/files.sha256" "$replay/scb"
```

## Mixed CLN and LND replay

Use the verified candidate-02 and the staged Build 38 executables. The runner creates both Core processes, both Lightning nodes and their credentials in fresh private state. It checks both Core nodes agree on the post-fork tip, verifies the peers negotiate an allowed static-remote-key type and requires secured commitments before broadcasting funding. Mixed evidence (local lab reference; not included), Pinned inputs (local lab reference; not included)

The mixed replay checks both views of the private static-remote-key funding outpoint. It waits for six confirmations and LND's enabled graph policy before payment. The cooperative close uses `1000perkb` to `50000perkb` with a 10,000-sat fee cap. LND requests a three-block remote delay for the second channel's sweep test. All addresses, peers and funds are local to the test.

```bash
isolated "$test_python" -B "$root/integration/check-cln-lnd.py" \
  --lightningd "$install/usr/local/bin/lightningd" --install-root "$install" \
  --manifest "$package/files.sha256" --lnd "$root/build/lnd-build38/lnd" \
  --lncli "$root/build/lnd-build38/lncli" \
  --evidence "$replay/mixed/summary.json"
```

Read `$replay/mixed/summary.json` and require `status=PASS`, both invoice settlements and four zero exits. A missing common channel type stops the exercise before funding. For the separately held preimage path see emergency recovery (local lab reference; not included).
