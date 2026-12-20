#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-archivv-nptel/granola}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Applying GitHub branch protection ruleset to ${REPO} (main)..."
gh api \
  --method POST \
  -H "Accept: application/vnd.github+json" \
  "/repos/${REPO}/rulesets" \
  --input "${SCRIPT_DIR}/main-rules.json"
echo "Branch protection ruleset applied successfully."
