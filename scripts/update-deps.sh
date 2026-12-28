#!/usr/bin/env bash
# Regenerate pkgs/wazuh-agent/deps.json for a Wazuh version bump.
#
# Usage:
#   scripts/update-deps.sh [WAZUH_VERSION]
#   nix run .#update -- [WAZUH_VERSION]
#
# With no argument it re-prefetches the pinned version (a no-op round-trip,
# useful to verify the script and the URLs still work).
#
# Since 5.0.0 upstream has no single DEPS_VERSION any more: every external
# dependency has its own content-addressed ref in src/deps.lock.mk, and the
# list a target needs is the Makefile's EXTERNAL_RES.  Both are read from the
# tagged source, so added, removed and bumped dependencies are picked up
# without editing deps.json by hand.
#
# libbpf-bootstrap is the exception: the pool only carries prebuilt binaries
# for it.  default.nix builds those two files from source instead, and fails
# the build if the pins in upstream's build_ebpf.sh move.
#
# After updating: nix build .#wazuh-agent — the checks in the derivation
# catch upstream changes that break the Nix patches.
#
# Requires: git, curl, jq, make, nix (nix-prefetch-github is run via nix run
# if not on PATH).

set -euo pipefail

repo_root=$(git rev-parse --show-toplevel)
deps_json=$repo_root/pkgs/wazuh-agent/deps.json
pool=https://packages.wazuh.com/deps/pool

version=${1:-$(jq -r .version "$deps_json")}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

raw=https://raw.githubusercontent.com/wazuh/wazuh/v${version}
curl -fsSL -o "$work/Makefile" "$raw/src/Makefile"
curl -fsSL -o "$work/deps.lock.mk" "$raw/src/deps.lock.mk" || {
  echo "ERROR: v${version} has no src/deps.lock.mk; this script needs Wazuh 5.0.0 or later" >&2
  exit 1
}

read -ra dep_names < <(make -s -C "$work" print-EXTERNAL_RES TARGET=agent 2> /dev/null)
if [ "${#dep_names[@]}" -eq 0 ]; then
  echo "ERROR: could not read EXTERNAL_RES from src/Makefile" >&2
  exit 1
fi
echo "wazuh v${version}: ${#dep_names[@]} external dependencies for TARGET=agent"

# prefetch_github REPO [FLAG...]: SRI hash of wazuh/REPO at the release tag.
# nix-prefetch-github, because the wazuh source needs its submodules.
prefetch_github() {
  local repo=$1 out hash
  shift
  if command -v nix-prefetch-github > /dev/null; then
    out=$(nix-prefetch-github "$@" --rev "v${version}" wazuh "$repo")
  else
    out=$(nix run nixpkgs#nix-prefetch-github -- "$@" --rev "v${version}" wazuh "$repo")
  fi
  hash=$(jq -r '.hash // .sha256' <<< "$out")
  case $hash in
    sha256-*) echo "$hash" ;;
    *) nix hash convert --hash-algo sha256 --to sri "$hash" ;;
  esac
}

echo "prefetching wazuh source v${version} (with submodules, can take a while)..."
src_hash=$(prefetch_github wazuh --fetch-submodules)
echo "  srcHash: $src_hash"

# Index templates that are compiled into the agent, released in lockstep.
indexer_plugins_hash=$(prefetch_github wazuh-indexer-plugins)
echo "  indexerPluginsHash: $indexer_plugins_hash"

# Runs in the background, one per dependency: writes $work/<name>.json.
prefetch_dep() {
  local name=$1 ref hash
  ref=$(sed -n "s|^DEP_REF_${name} := ||p" "$work/deps.lock.mk")
  if [ -z "$ref" ]; then
    echo "ERROR: no DEP_REF_${name} in src/deps.lock.mk" >&2
    return 1
  fi
  hash=$(nix store prefetch-file --json "$pool/$ref/sources/${name}.tar.gz" | jq -er .hash)
  jq -n --arg n "$name" --arg r "$ref" --arg h "$hash" \
    '{($n): {ref: $r, hash: $h}}' > "$work/$name.json"
  echo "  $ref"
}

echo "prefetching dependencies..."
pids=()
files=()
for name in "${dep_names[@]}"; do
  [ "$name" != libbpf-bootstrap ] || continue
  prefetch_dep "$name" &
  pids+=("$!")
  files+=("$work/$name.json")
done
for pid in "${pids[@]}"; do
  wait "$pid" || { echo "ERROR: prefetching a dependency failed" >&2; exit 1; }
done
deps_obj=$(jq -s add "${files[@]}")

jq -nS \
  --arg version "$version" \
  --arg srcHash "$src_hash" \
  --arg indexerPluginsHash "$indexer_plugins_hash" \
  --argjson deps "$deps_obj" \
  '{version: $version, srcHash: $srcHash, indexerPluginsHash: $indexerPluginsHash, deps: $deps}' \
  > "${deps_json}.new"
mv "${deps_json}.new" "$deps_json"

echo
echo "wrote $deps_json"
git -C "$repo_root" --no-pager diff --stat -- "$deps_json" || true
echo
echo "next: nix build .#wazuh-agent"
