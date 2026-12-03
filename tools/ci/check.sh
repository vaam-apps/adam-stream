#!/usr/bin/env bash
# Everything CI runs on a pull request, on this machine's tools: `just check` calls it.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

tools/ci/rust.sh
tools/ci/sast.sh
