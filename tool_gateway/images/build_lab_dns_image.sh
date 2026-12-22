#!/usr/bin/env bash
# Build the lab's DNS server (recon batch 1): the one nameserver dns.resolve (dnsx) may be pointed
# at in a test. tool_gateway/images/lab_dns_server.py says what it answers and how it refuses.
#
# The same route as the web target and the egress proxy: python's stdlib staged into a scratch
# image (_python_scratch.sh), nothing of the build host's packages (R40), and the interpreter
# started -I -S. No shell, no package manager, no resolver library of its own: the server is one
# stdlib script that answers a fixed table, never recurses and never forwards.
set -euo pipefail

IMAGE="${IMAGE:-cyberorch/lab-dns:local}"
PY="${PY:-$(command -v python3)}"
PYVER="$("$PY" -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
PYLIB="$("$PY" -c 'import sysconfig;print(sysconfig.get_paths()["stdlib"])')"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

[ -x "$PY" ] || { echo "error: python3 not found on the host" >&2; exit 1; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tool_gateway/images/_python_scratch.sh
. "$here/_python_scratch.sh"

mkdir -p "$STAGE"/{usr/bin,usr/lib,lib64,etc,opt}
scratch_stage_python
scratch_verify_stage
cp "$here/lab_dns_server.py" "$STAGE/opt/lab_dns_server.py"

scratch_verify_clean

tar -C "$STAGE" -c . \
  | docker import \
      --change 'CMD ["/usr/bin/python3", "-I", "-S", "-u", "/opt/lab_dns_server.py"]' \
      - "$IMAGE" >/dev/null

scratch_verify_image "$IMAGE" socket
echo "built $IMAGE (python $PYVER)"
