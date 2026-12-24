#!/bin/bash
# Build the "bloodwalk" image, with Docker or, if that is missing, Podman.
# ENGINE=podman chooses when both are installed.
set -euo pipefail
cd "$(dirname "$0")"
engine=${ENGINE:-$(command -v docker || command -v podman)} || { echo "needs docker or podman" >&2; exit 1; }
"$engine" build -t bloodwalk "$@" .
