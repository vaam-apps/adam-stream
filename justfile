# The checks CI runs, runnable before you push. CI calls the same scripts (tools/ci/), so a pass here is a pass there.
# https://just.systems installs just.

# List the recipes.
default:
    @just --list --unsorted

# Everything CI runs on a pull request, on this machine's tools.
check:
    tools/ci/check.sh

# fmt, clippy, the tests and the docs.
rust:
    tools/ci/rust.sh

# cargo deny: advisories, bans, licenses, sources.
sast:
    tools/ci/sast.sh
