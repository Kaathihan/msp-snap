#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI="${REPO_DIR}/.venv/bin/msp-snap"
if [[ ! -x "$CLI" ]]; then
  CLI="msp-snap"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Running msp-snap demo in ${WORK_DIR}..."
"$CLI" capture \
  --redact-ips \
  --hosts example.com \
  --out "${WORK_DIR}/snap.json" \
  --md "${WORK_DIR}/ticket.md" \
  --html "${WORK_DIR}/report.html"

echo ""
echo "Generated files in ${WORK_DIR}:"
ls -lh "${WORK_DIR}"
