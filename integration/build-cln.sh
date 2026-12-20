#!/usr/bin/env bash
# Run in a route-free Linux network namespace with a verified ext4 checkout.
set -euo pipefail
umask 077

if [[ $# != 3 ]]; then
    echo "Usage: $0 SOURCE COMMIT NEW_ARTIFACT_DIRECTORY" >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
source_dir=$(realpath -e -- "$1")
revision=$2
artifact=$(realpath -m -- "$3")
[[ $artifact == "$root"/artifacts/* && ! -e $artifact && ! -L $artifact ]]
[[ $source_dir == /tmp/btg-core-lightning-*/* ]]
[[ $(findmnt -n -o FSTYPE -T "$source_dir") == ext4 && $source_dir != *[[:space:]]* ]]
[[ $(uname -m) == x86_64 ]]
grep -qx 'VERSION_ID="22.04"' /etc/os-release
[[ $(ip -brief link | awk '{print $1}') == lo ]]
[[ -z $(ip route show) && -z $(ip -6 route show) ]]

cd -- "$source_dir"
[[ $(git rev-parse HEAD) == "$revision" ]]
git merge-base --is-ancestor e8b1609e67575036bd80aec32605e830f8f651cc "$revision"
[[ -z $(git --no-optional-locks status --porcelain --ignore-submodules=none) ]]
expected_submodules=$(cat <<'PINS'
67fc83bc953324f4759e52951921d730d7e65099 external/gheap
18e9fe42cbfe21d65076f5c77ae2be379ad1270f external/jsmn
793921876c981ce49759114d7bb89bb89b2d3a2d external/libbacktrace
0c41f38fb1c201786e9c3ac9eae4f5f80c051399 external/libwally-core
45f6f0f158c5ae80a2c8a53398ea4adbf19af6dc external/libwally-core/src/secp256k1
PINS
)
actual_submodules=$(git submodule status --recursive | awk '{print $1, $2}')
[[ $actual_submodules == "$expected_submodules" ]]

scratch=$(mktemp -d /tmp/btg-core-lightning-build-kit.XXXXXXXX)
sysroot=$scratch/sysroot
stage=$scratch/stage
mkdir -- "$sysroot" "$stage"
printf 'Build files %s\n' "$scratch"
(
    cd -- "$root/build/tools/debs"
    sha256sum -c "$root/integration/cln-build-packages.sha256"
    while read -r _ package; do
        dpkg-deb -x "$package" "$sysroot"
    done < "$root/integration/cln-build-packages.sha256"
)
export LC_ALL=C TZ=UTC
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$revision")
export PATH="$sysroot/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PYTHON=python3 PYTEST=
export PKG_CONFIG_PATH="$sysroot/usr/lib/x86_64-linux-gnu/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR="$sysroot" PKG_CONFIG_ALLOW_SYSTEM_CFLAGS=1 PKG_CONFIG_ALLOW_SYSTEM_LIBS=1
export LD_LIBRARY_PATH="$sysroot/usr/lib/x86_64-linux-gnu:$sysroot/usr/lib"
export PYTHONPATH="$sysroot/usr/lib/python3/dist-packages"
export CDEBUGFLAGS="-std=gnu11 -g -fstack-protector-strong"
# Upstream unexports CFLAGS. Use the same path mapping for its external
# libraries by supplying the compiler that each configure invokes.
export CC="$scratch/cc"
printf '#!/usr/bin/env bash\nexec /usr/bin/cc %q %q "$@"\n' \
    "-ffile-prefix-map=$source_dir=/usr/src/cln" \
    "-ffile-prefix-map=$sysroot=/usr/src/cln-sysroot" > "$CC"
chmod u+x "$CC"

./configure --disable-rust
make -j4
make -j4 install DESTDIR="$stage"

mkdir -p -- "$(dirname -- "$artifact")"
mkdir -- "$artifact"
archive="$artifact/btg-core-lightning-linux-amd64.tar.gz"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -C "$stage" -cf - . \
    | gzip -n > "$archive"
(
    cd -- "$artifact"
    sha256sum "$(basename -- "$archive")" > SHA256SUMS
)
(
    cd -- "$stage"
    find . -type f -print0 | sort -z | xargs -0 sha256sum
) > "$artifact/files.sha256"
{
    printf 'CLN commit %s\n' "$revision"
    printf 'SOURCE_DATE_EPOCH %s\n' "$SOURCE_DATE_EPOCH"
    git submodule status --recursive
    cc --version | sed -n '1p'
    python3 --version
    dpkg-query -W gcc g++ binutils make autoconf automake libtool libsodium-dev zlib1g-dev
    "$stage/usr/local/bin/lightningd" --version
} > "$artifact/build-info.txt"
