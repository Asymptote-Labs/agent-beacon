#!/usr/bin/env bash
# Runs the request differential end to end: writes the calls, sends them from Modal (where the
# provider keys live), and prints the comparison table. Run from anywhere; see README.md.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=scripts/differential/out
mkdir -p "$out"
go run ./scripts/differential calls >"$out/calls.json"
"${MODAL:-modal}" run scripts/differential/provider_app.py::run --calls "$out/calls.json" --out "$out/provider.json"
go run ./scripts/differential compare "$out/provider.json" | tee "$out/report.md"
