#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-archivv-nptel/granola}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Creating standing engineering guide issue on ${REPO}..."
gh issue create \
  --repo "${REPO}" \
  --title "Standing Engineering Guide: 4-Layer Production Standard & CI Verification Gate" \
  --body-file "${SCRIPT_DIR}/standing-guide-issue.md"
echo "Standing guide issue created."
