#!/bin/sh
# Copy samples/drop to a temp folder, scan the copy, print the exit code.
# With --v2, scan samples/drop_v2 instead (BOM, Latin-1 and windows-1252 XML, sub-folders).
# The sample folder stays unchanged. This script always exits 0.
cd "$(dirname "$0")/.." || exit 1
rm -rf .demo_tmp
mkdir .demo_tmp
if [ "$1" = "--v2" ]; then
  cp -R samples/drop_v2 .demo_tmp/drop_v2
  go run ./cmd/file-drop-watcher scan --dir .demo_tmp/drop_v2 --rules samples/rules_v2.json --now 2026-11-15T00:00:00Z --recursive
else
  cp -R samples/drop .demo_tmp/drop
  go run ./cmd/file-drop-watcher scan --dir .demo_tmp/drop --rules samples/rules.json --now 2026-11-15T00:00:00Z
fi
echo "exit code: $?"
rm -rf .demo_tmp
