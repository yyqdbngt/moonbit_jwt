#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

secret='01234567890123456789012345678901'
claims='{"sub":"cli-user","iss":"cli-smoke","exp":2000000000}'

token="$(moon run cmd/jwt-cli --target native -- sign HS256 "$claims" "$secret")"
case "$token" in
  *.*.*) ;;
  *) echo "sign did not emit compact JWT" >&2; exit 1 ;;
esac

verified="$(moon run cmd/jwt-cli --target native -- verify "$token" "$secret")"
printf '%s' "$verified" | grep -q '"ok":true'
printf '%s' "$verified" | grep -q '"algorithm":"HS256"'

decoded="$(moon run cmd/jwt-cli --target native -- decode "$token")"
printf '%s' "$decoded" | grep -q '"sub":"cli-user"'
printf '%s' "$decoded" | grep -q '"iss":"cli-smoke"'

rejected="$(moon run cmd/jwt-cli --target native -- verify "$token" 'wrong-secret')"
printf '%s' "$rejected" | grep -q '"ok":false'
printf '%s' "$rejected" | grep -q 'invalid signature'

printf 'JWT CLI smoke test passed.\n'
