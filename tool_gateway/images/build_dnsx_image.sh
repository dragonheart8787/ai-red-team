#!/usr/bin/env bash
# Build the image dns.resolve (dnsx) runs in (recon batch 1) -- the registry-less scratch route of
# build_gitleaks_image.sh.
#
# dnsx is one statically linked Go binary. It is not taken from the host: it is downloaded from
# the project's release page at the pinned version and checked against a sha256 pinned in THIS
# FILE (taken from the release's own dnsx_${DNSX_VERSION}_checksums.txt), so a moved tag or a
# tampered mirror fails the build instead of changing what runs. Override DNSX_ZIP to build
# offline from a copy of that same file (the checksum is still enforced). The release ships a
# zip, not a tarball; python's own zipfile module unpacks it, so the host needs no unzip.
#
# What is inside: dnsx, a passwd entry for uid 10001, an empty /work (the adapter's working
# directory: dnsx reads an argument that names an existing file as that file, so the directory
# it runs in holds nothing) and a manifest. No shell, no package manager, no resolv.conf of its
# own. The adapter always passes -duc (no update check) and -r (only the resolver the capability
# names); the self-check below runs with no network at all.
set -euo pipefail

IMAGE="${IMAGE:-cyberorch/dnsx:local}"
# Keep equal to DNSX_VERSION in tool_gateway/adapters/dnsx.py; a test reads both.
DNSX_VERSION="${DNSX_VERSION:-1.3.1}"
# sha256 of dnsx_${DNSX_VERSION}_linux_amd64.zip, from the release's checksums file.
DNSX_SHA256="${DNSX_SHA256:-438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533}"
DNSX_URL="https://github.com/projectdiscovery/dnsx/releases/download/v${DNSX_VERSION}/dnsx_${DNSX_VERSION}_linux_amd64.zip"
PY="${PY:-$(command -v python3)}"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

need() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "error: $1 not found on the host." >&2
        exit 1
    }
}
need docker
need sha256sum
[ -x "$PY" ] || { echo "error: python3 not found on the host" >&2; exit 1; }

zip="${DNSX_ZIP:-}"
if [ -z "$zip" ]; then
    need curl
    zip="$STAGE/dnsx.zip.download"
    curl -fsSL -o "$zip" "$DNSX_URL"
fi
echo "${DNSX_SHA256}  ${zip}" | sha256sum -c - >/dev/null || {
    echo "error: $zip does not match the pinned sha256 for dnsx ${DNSX_VERSION}" >&2
    exit 1
}

mkdir -p "$STAGE/x"
"$PY" -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("dnsx", sys.argv[2])' \
    "$zip" "$STAGE/x"

tree="$STAGE/tree"
mkdir -p "$tree"/{usr/bin,etc,tmp,work,home/dnsx,etc/cyberorch}
cp "$STAGE/x/dnsx" "$tree/usr/bin/dnsx"
chmod 0755 "$tree/usr/bin/dnsx"
printf 'root:x:0:0:root:/:/bin/false\ndnsx:x:10001:10001:dnsx:/home/dnsx:/bin/false\n' \
    > "$tree/etc/passwd"
printf 'dnsx:x:10001:\n' > "$tree/etc/group"
printf 'hosts: files\n' > "$tree/etc/nsswitch.conf"

{ echo "dnsx_version=${DNSX_VERSION}"
  echo "dnsx_sha256=${DNSX_SHA256}"
  echo "built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"; } > "$tree/etc/cyberorch/dnsx-manifest.txt"

# No ENTRYPOINT: the command the adapter builds carries the binary itself (as nmap and gitleaks).
tar -C "$tree" -c . | docker import \
    --change 'USER 10001:10001' \
    --change 'ENV HOME=/home/dnsx' \
    --change 'WORKDIR /work' \
    - "$IMAGE" >/dev/null

# The binary inside the image reports the pinned version, run the way the sandbox runs it
# (non-root, cap-dropped, read-only root, no network), and with no update check.
out="$(timeout 60 docker run --rm --network none --cap-drop ALL \
    --security-opt no-new-privileges:true --read-only \
    --tmpfs /tmp:rw,mode=1777 \
    "$IMAGE" /usr/bin/dnsx -version -duc -nc 2>&1)" || true
echo "--- self-check output ---"
echo "$out"
echo "$out" | grep -q "Current Version: ${DNSX_VERSION}$" || {
    echo "error: $IMAGE does not report dnsx ${DNSX_VERSION}" >&2
    exit 1
}
echo "built $IMAGE (dnsx ${DNSX_VERSION})"
