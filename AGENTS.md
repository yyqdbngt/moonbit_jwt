# MoonBit JWT — Development Guide

## Commands
```bash
moon fmt --check
moon check --deny-warn
moon test --deny-warn
moon test --target all
moon info
```

## Conventions
- Every top-level definition needs `///|` doc comment.
- All public types use `derive(Debug, Eq)` and `pub(all)`.
- Errors use custom `enum JwtError`.
- Tests: `*_wbtest.mbt` with `assert_eq`/`assert_true`/`fail`.
