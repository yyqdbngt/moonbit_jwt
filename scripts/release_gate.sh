#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1

phase() { printf '\n==> %s\n' "$1"; }

phase "toolchain"
moon version
python3 --version
git --version

phase "format"
moon fmt --check

phase "generated public interfaces"
before=$(mktemp)
after=$(mktemp)
trap 'rm -f "$before" "$after"' EXIT
find . -name '*.mbti' -not -path './_build/*' -print0 | sort -z | xargs -0 shasum -a 256 > "$before"
moon info
find . -name '*.mbti' -not -path './_build/*' -print0 | sort -z | xargs -0 shasum -a 256 > "$after"
diff -u "$before" "$after"
git diff --exit-code -- '*.mbti'

phase "static checks"
moon check --deny-warn

phase "build"
moon build

phase "default target tests"
moon test --deny-warn

phase "cross-target tests"
moon test --target all

phase "python syntax"
python3 -m compileall -q scripts tests/python

phase "python unit tests"
python3 -m unittest discover -s tests/python -p 'test_*.py' -v

phase "independent conformance fixtures"
python3 scripts/jwt_conformance.py validate
python3 scripts/jwt_conformance.py run -- moon run cmd/jwt-cli --target native --

phase "native CLI black-box smoke"
bash scripts/jwt_cli_smoke.sh

phase "engineering evidence"
python3 scripts/project_audit.py --check

printf '\nRelease gate passed.\n'
