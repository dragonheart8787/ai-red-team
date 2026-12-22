#!/usr/bin/env bash
# Build the image http.fingerprint (whatweb) runs in (plan items 262, 265; docs/ADR_WHATWEB.md).
#
# Acquisition option (b), the owner's decision:
#   * whatweb's source is the commit WHATWEB_COMMIT of the official repository, fetched by that
#     full commit id with git and checked two ways before it is used: `git rev-parse HEAD` must be
#     the pinned id (git computes it from the content it received: tree, parent, message), and a
#     sha256 over the sorted list of every file's own sha256 must be WHATWEB_TREE_SHA256 (recorded
#     from two independent clones at commit A; it does not depend on git's SHA-1, nor on the git
#     or tar version that produced the files). Override WHATWEB_SRC to build from a local checkout
#     instead; both checks still apply.
#   * the two gems whatweb needs beyond Ruby's default gems are downloaded from rubygems.org (or
#     read from WHATWEB_GEMS_DIR) and checked against the sha256 pinned below before they are
#     copied into the build context. rubygems.org publishes these sha256 values for each version.
#   * the base is ruby:3.2-slim, pinned by digest.
# The image is then built with `docker build --network none`: no RUN step can reach a network, so
# the gems can only be installed from the checked files (gem install --local).
set -euo pipefail

IMAGE="${IMAGE:-cyberorch/whatweb:local}"
BASE="${BASE:-ruby:3.2-slim@sha256:84184c9e2c368885a1d0c93ad1953c33d81081058d274b87b4aa6f3e209e5d16}"
# Keep equal to WHATWEB_VERSION / WHATWEB_COMMIT in tool_gateway/adapters/whatweb.py; a test reads both.
WHATWEB_VERSION="${WHATWEB_VERSION:-0.6.4}"
WHATWEB_COMMIT="${WHATWEB_COMMIT:-d279d93042d034f3fd29d5a893d44ccc0595d3f8}"
WHATWEB_TREE_SHA256="${WHATWEB_TREE_SHA256:-dfaffd75986a48b330b9c45e90646ca070d49888264cd65f341c5fad19393bc0}"
WHATWEB_REPO="https://github.com/urbanadventurer/WhatWeb.git"
ADDRESSABLE_SHA256="5e13b9c001adf01dd65ad6e0d2a91d2bc07885c0ff2b83f48cbcd95e08d9de62"
PUBLIC_SUFFIX_SHA256="065ce917c650e71ed3b79f29f950cc64bcec8bf360baf664e0d850a8f3d79db9"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

need() {
    command -v "$1" >/dev/null 2>&1 || { echo "error: $1 not found on the host." >&2; exit 1; }
}
need docker
need git
need sha256sum

# --- the source -----------------------------------------------------------------------------
src="$STAGE/src"
if [ -n "${WHATWEB_SRC:-}" ]; then
    git clone -q --no-hardlinks "$WHATWEB_SRC" "$src"
    git -C "$src" -c advice.detachedHead=false checkout -q "$WHATWEB_COMMIT"
else
    git init -q "$src"
    git -C "$src" fetch -q --depth 1 "$WHATWEB_REPO" "$WHATWEB_COMMIT"
    git -C "$src" -c advice.detachedHead=false checkout -q FETCH_HEAD
fi
got="$(git -C "$src" rev-parse HEAD)"
[ "$got" = "$WHATWEB_COMMIT" ] || {
    echo "error: whatweb checkout is $got, not the pinned $WHATWEB_COMMIT" >&2
    exit 1
}
tree="$(cd "$src" && find . -path ./.git -prune -o -type f -print | LC_ALL=C sort \
    | xargs -d '\n' sha256sum | sha256sum | cut -d' ' -f1)"
[ "$tree" = "$WHATWEB_TREE_SHA256" ] || {
    echo "error: whatweb file list sha256 is $tree, not the pinned $WHATWEB_TREE_SHA256" >&2
    exit 1
}
# Only what runs: the program, its library, the plugin directories it loads, the licence.
ctx="$STAGE/ctx"
mkdir -p "$ctx/whatweb" "$ctx/gems"
cp -a "$src/whatweb" "$src/lib" "$src/plugins" "$src/my-plugins" "$src/LICENSE" "$ctx/whatweb/"

# --- the gems -------------------------------------------------------------------------------
for spec in "addressable-2.10.0 $ADDRESSABLE_SHA256" "public_suffix-7.1.0 $PUBLIC_SUFFIX_SHA256"; do
    set -- $spec
    gem="$ctx/gems/$1.gem"
    if [ -n "${WHATWEB_GEMS_DIR:-}" ]; then
        cp "$WHATWEB_GEMS_DIR/$1.gem" "$gem"
    else
        need curl
        curl -fsSL -o "$gem" "https://rubygems.org/downloads/$1.gem"
    fi
    echo "$2  $gem" | sha256sum -c - >/dev/null || {
        echo "error: $1.gem does not match its pinned sha256" >&2
        exit 1
    }
done

cp "$here/whatweb.Dockerfile" "$ctx/Dockerfile"
docker build -q --network none \
    --build-arg "BASE=$BASE" --build-arg "WHATWEB_COMMIT=$WHATWEB_COMMIT" \
    -t "$IMAGE" "$ctx" >/dev/null

# --- the self-check: the way the sandbox runs it (no network, read-only, cap-dropped, non-root) --
printf 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.1\r\nContent-Type: text/html\r\n\r\n<html><title>t</title></html>' \
    > "$STAGE/response.http"
chmod 0644 "$STAGE/response.http"
out="$(timeout 120 docker run --rm --network none --cap-drop ALL \
    --security-opt no-new-privileges:true --read-only \
    -v "$STAGE/response.http:/work/response.http:ro" \
    "$IMAGE" /usr/local/bin/ruby --disable=rubyopt /usr/share/whatweb/whatweb \
    -a 1 --follow-redirect=never --max-redirects 0 --color=never --quiet --log-json=- \
    /work/response.http 2>&1)" || true
echo "--- self-check output ---"
echo "$out"
echo "$out" | grep -q '"Apache"' || {
    echo "error: $IMAGE did not fingerprint the self-check response" >&2
    exit 1
}
version="$(timeout 60 docker run --rm --network none --read-only "$IMAGE" \
    /usr/local/bin/ruby --disable=rubyopt /usr/share/whatweb/whatweb --version 2>&1)" || true
echo "$version" | grep -q "WhatWeb version ${WHATWEB_VERSION}" || {
    echo "error: $IMAGE reports '$version', not WhatWeb ${WHATWEB_VERSION}" >&2
    exit 1
}
echo "built $IMAGE (whatweb ${WHATWEB_VERSION}, commit ${WHATWEB_COMMIT})"
