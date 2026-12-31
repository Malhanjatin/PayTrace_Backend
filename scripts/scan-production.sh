#!/usr/bin/env bash
# Downloads and scans the image that is live. Before the first release there is none, which is fine.
# Any other reason for not getting it is a failure, because then nothing was checked.
#
#   scripts/scan-production.sh <image>
set -euo pipefail

if ! message="$(docker pull --quiet "$1" 2>&1)"; then
  if grep -qiE "manifest unknown|not found" <<<"$message"; then
    echo "::warning::There is no production image yet, so nothing was scanned."
    exit 0
  fi
  echo "The production image could not be downloaded: $message" >&2
  exit 1
fi
docker save --output image.tar "$1"
"$(dirname "$0")/scan-image.sh" image.tar
