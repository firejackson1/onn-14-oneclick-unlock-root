#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required. Run ./install-linux.sh first." >&2
    exit 1
fi

exec python3 "$SCRIPT_DIR/onn_oneclick.py" "$@"
