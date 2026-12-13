#!/usr/bin/env bash
# Regenerate demo visuals from real runs against the bundled risky app.
set -euo pipefail
unset NO_COLOR
cd "$(dirname "$0")/.."
FORCE_COLOR=1 PYTHONPATH=src python3 -m lockguard examples/risky-app --fail-on never \
  | python3 tools/ansi2svg.py --title "lockguard — examples/risky-app" --prompt "lockguard examples/risky-app" --max-lines 44 > assets/demo.svg
PYTHONPATH=src python3 -m lockguard examples/risky-app -f html -o assets/sample-report.html --fail-on never
echo "assets regenerated"
