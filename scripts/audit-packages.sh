#!/usr/bin/env bash
# Fails if a package in uv.lock has a known security problem. pip-audit does not rate problems, so
# any known one fails and not only the high ones.
set -euo pipefail

list="$(mktemp)"
trap 'rm -f "$list"' EXIT
uv export --quiet --locked --format requirements-txt > "$list"
uv run --quiet --locked pip-audit -r "$list" --require-hashes --disable-pip --progress-spinner off
