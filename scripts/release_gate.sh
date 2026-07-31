#!/bin/bash
set -e
echo "==> moon version"
moon version
echo "==> moon fmt --check"
moon fmt --check || { echo "Format failed. Run moon fmt."; exit 1; }
echo "==> moon info"
moon info
git diff --exit-code -- pkg.generated.mbti || { echo "mbti out of date."; exit 1; }
echo "==> moon check --deny-warn"
moon check --deny-warn
echo "==> moon test --deny-warn"
moon test --deny-warn
echo "==> moon test --target all"
moon test --target all
echo ""
echo "✅ All checks passed."
