#!/usr/bin/env bash
# Builds a throwaway git repository with two commits, so you can try
# `drift-tracker history` against real git history instead of two bare
# files. Safe to re-run -- it wipes and recreates the target directory.
#
# Usage:
#   ./examples/setup_demo_repo.sh [target_dir]
#   drift-tracker history --repo <target_dir> --rule-path rules/rule.yml \
#       --events examples/sample_events/events.json --html history_report.html

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="${1:-/tmp/drift-tracker-demo-repo}"

rm -rf "$TARGET_DIR"
mkdir -p "$TARGET_DIR/rules"
cd "$TARGET_DIR"

git init -q
git config user.email "demo@example.com"
git config user.name "Detection Drift Tracker Demo"

cp "$SCRIPT_DIR/rules/suspicious_powershell_v1.yml" rules/rule.yml
git add .
git commit -q -m "Add suspicious PowerShell encoded-command rule"

cp "$SCRIPT_DIR/rules/suspicious_powershell_v2.yml" rules/rule.yml
git add .
git commit -q -m "Refactor rule: add pwsh.exe + hidden-window detection"

echo "Demo repo created at: $TARGET_DIR"
echo
echo "Try:"
echo "  drift-tracker history --repo $TARGET_DIR --rule-path rules/rule.yml \\"
echo "      --events $SCRIPT_DIR/sample_events/events.json --html history_report.html"
