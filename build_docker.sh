#!/bin/bash
# Build the "bloodwalk" image, with Docker or, if that is missing, Podman.
set -euo pipefail
cd "$(dirname "$0")"
engine=$(command -v docker || command -v podman) || { echo "needs docker or podman" >&2; exit 1; }
"$engine" build -t bloodwalk "$@" .
