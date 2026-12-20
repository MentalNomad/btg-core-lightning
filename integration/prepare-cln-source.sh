#!/usr/bin/env bash
# Prepare a fresh ext4 checkout from locally retained Git objects.
set -euo pipefail
umask 077

if [[ $# != 1 && $# != 2 ]]; then
    echo "Usage: $0 COMMIT [CANDIDATE_GIT_BUNDLE]" >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
revision=$1
bundle_dir=$root/build/source-dependencies
(
    cd -- "$bundle_dir"
    sha256sum -c "$root/integration/cln-source-bundles.sha256" >&2
)

scratch=$(mktemp -d /tmp/btg-core-lightning-source.XXXXXXXX)
source_dir=$scratch/source
git init --quiet "$source_dir"
tag=refs/tags/v26.06.10
git -C "$source_dir" fetch --quiet --no-tags "$bundle_dir/cln-v26.06.10.bundle" "$tag:$tag"
[[ $(git -C "$source_dir" rev-parse "$tag") == 081a5a6e9f712d8e0aa8ae30557b97f6355727a0 ]]
[[ $(git -C "$source_dir" rev-parse "$tag^{commit}") == e8b1609e67575036bd80aec32605e830f8f651cc ]]
if [[ $# == 2 ]]; then
    candidate_bundle=$(realpath -e -- "$2")
    git -C "$source_dir" bundle verify "$candidate_bundle" >&2
    git -C "$source_dir" fetch --quiet --no-tags "$candidate_bundle" refs/heads/btg/candidate
fi
git -C "$source_dir" checkout --quiet --detach "$revision"
[[ $(git -C "$source_dir" rev-parse HEAD) == "$revision" ]]

stage_submodules() {
    local repo=$1
    git -C "$repo" config --file .gitmodules --get-regexp '^submodule\..*\.path$' |
        while read -r key path; do
            git -C "$repo" config "${key%.path}.url" "$bundle_dir/${path##*/}.bundle"
        done
    git -C "$repo" -c protocol.file.allow=always submodule update --quiet --init
}
stage_submodules "$source_dir"
stage_submodules "$source_dir/external/libwally-core"
printf '%s\n' "$source_dir"
