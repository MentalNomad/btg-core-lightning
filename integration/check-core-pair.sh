#!/usr/bin/env bash
# Run with unshare --net -- bash. Only the two synthetic Core peers can connect.
set -euo pipefail
umask 077

root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
output=${1:?provide a new evidence JSON path}
[[ ! -e $output && ! -L $output ]]
[[ $(ip -brief link | wc -l) == 1 && $(ip -brief link | awk '{print $1}') == lo ]]
ip link set lo up
[[ -z $(ip route show) && -z $(ip -6 route show) ]]

modern=$root/build/core-31.1
legacy=$root/build/core-0.21.3
fixture=$root/build/fixtures/btg21-regtest-0-2056.dat
sha256sum -c <<EOF
65a606a77ff19db61ca0eb49e4923b9b3f2d803d89ead06457f770da0db003f0  $modern/bitcoind
292b60a7a63fcb93fa0a8a92f632894be44486bfcc769ea230ba349f12aa3881  $modern/bitcoin-cli
30f22ab7adc834d88fef1f63e2d7087b4650f857b5f479d758ab083f8fdbdf9d  $legacy/bgoldd
765e669e2ab5a5b222ec0d87f72f7302b6cdd21e5240d44c933e3742afc96aaa  $legacy/bgold-cli
4e0c4165cf373315e25fb2b8ab015070eeced2a4be884e74b7598d932b94f8e0  $fixture
EOF

scratch=$(mktemp -d /tmp/btg-core-lightning-core-pair.XXXXXXXX)
printf 'Test directory %s\n' "$scratch"
mkdir -- "$scratch/modern" "$scratch/legacy"
modern_rpc() { "$modern/bitcoin-cli" -regtest -datadir="$scratch/modern" -rpcport=29841 "$@"; }
legacy_rpc() { "$legacy/bgold-cli" -regtest -datadir="$scratch/legacy" -rpcport=29842 "$@"; }

modern_pid=
legacy_pid=
stop_core() {
    local rpc=$1 pid=$2
    [[ -n $pid ]] || return 0
    if kill -0 "$pid" 2>/dev/null; then
        "$rpc" -rpcclienttimeout=10 stop >/dev/null 2>&1 || kill -TERM "$pid" 2>/dev/null || true
    fi
    wait "$pid"
}

cleanup() {
    local result=$?
    trap - EXIT
    stop_core legacy_rpc "$legacy_pid" || result=1
    stop_core modern_rpc "$modern_pid" || result=1
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_height() {
    local rpc=$1 target=$2 pid=$3 height deadline=$((SECONDS + 120))
    while ((SECONDS < deadline)); do
        kill -0 "$pid"
        height=$("$rpc" -rpcclienttimeout=5 getblockcount 2>/dev/null) || height=
        [[ $height == "$target" ]] && return 0
        sleep 0.5
    done
    echo "$rpc did not reach height $target" >&2
    return 1
}

common=(-regtest -server=1 -daemon=0 -printtoconsole=1 -rpcbind=127.0.0.1
        -rpcallowip=127.0.0.1 -dnsseed=0 -discover=0 -listenonion=0 -par=2)
"$modern/bitcoind" "${common[@]}" -datadir="$scratch/modern" -rpcport=29841 \
    -listen=1 -bind=127.0.0.1:29843 -fixedseeds=0 -connect=0 -loadblock="$fixture" \
    >"$scratch/modern.log" 2>&1 &
modern_pid=$!
wait_height modern_rpc 2056 "$modern_pid"

"$legacy/bgoldd" "${common[@]}" -datadir="$scratch/legacy" -rpcport=29842 \
    -listen=0 -connect=127.0.0.1:29843 >"$scratch/legacy.log" 2>&1 &
legacy_pid=$!
wait_height legacy_rpc 2056 "$legacy_pid"

for variant in modern legacy; do
    "${variant}_rpc" getblockchaininfo >"$scratch/$variant-chain.json"
    "${variant}_rpc" getnetworkinfo >"$scratch/$variant-network.json"
    "${variant}_rpc" getpeerinfo >"$scratch/$variant-peers.json"
    "${variant}_rpc" getblockhash 2001 >"$scratch/$variant-2001.txt"
done
stop_core legacy_rpc "$legacy_pid"
legacy_pid=
stop_core modern_rpc "$modern_pid"
modern_pid=
[[ ! -e $scratch/modern/regtest/.cookie && ! -e $scratch/legacy/regtest/.cookie ]]

python3 -I -B - "$scratch" "$output" <<'PY'
import json
import sys
from pathlib import Path

scratch, output = map(Path, sys.argv[1:])
expected_tip = "0748f4f8560d29c4f9d316af0e1544cc7d3999444600b473e22e8c614ce5911e"
expected_versions = {"modern": 310100, "legacy": 210300}
result = {"status": "PASS", "height": 2056, "tip": expected_tip, "nodes": {}}
for variant, version in expected_versions.items():
    chain, network, peers = (
        json.loads((scratch / f"{variant}-{kind}.json").read_text())
        for kind in ("chain", "network", "peers")
    )
    assert chain["chain"] == "regtest" and chain["blocks"] == 2056
    assert chain["bestblockhash"] == expected_tip
    assert network["version"] == version and network["subversion"].startswith("/Bitcoin Gold:")
    assert len(peers) == 1 and peers[0]["addr"].startswith("127.0.0.1:")
    peer = peers[0]
    assert peer["inbound"] == (variant == "modern")
    if variant == "legacy":
        assert peer["addr"] == "127.0.0.1:29843" and peer["subver"] == "/Bitcoin Gold:31.1.0/"
        assert all(chain["softforks"][name]["active"] for name in ("csv", "segwit"))
    else:
        assert peer["subver"] == "/Bitcoin Gold:0.21.3/"
    result["nodes"][variant] = {
        "version": network["version"],
        "subversion": network["subversion"],
        "peer_version": peers[0]["subver"],
        "peer_endpoint": peers[0]["addr"],
        "peer_inbound": peer["inbound"],
        "has_unified_softforks": "softforks" in chain,
        "block_2001": (scratch / f"{variant}-2001.txt").read_text().strip(),
        "exit": 0,
    }
assert result["nodes"]["modern"]["block_2001"] == result["nodes"]["legacy"]["block_2001"]
with output.open("x", encoding="utf-8") as stream:
    json.dump(result, stream, indent=2)
    stream.write("\n")
print(json.dumps(result, indent=2))
PY
