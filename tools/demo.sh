#!/bin/sh
# Copy samples/drop to a temp folder, scan the copy, print the exit code.
# The sample folder stays unchanged. This script always exits 0.
cd "$(dirname "$0")/.." || exit 1
rm -rf .demo_tmp
mkdir .demo_tmp
cp -R samples/drop .demo_tmp/drop
go run ./cmd/file-drop-watcher scan --dir .demo_tmp/drop --rules samples/rules.json --now 2026-11-15T00:00:00Z
echo "exit code: $?"
rm -rf .demo_tmp
