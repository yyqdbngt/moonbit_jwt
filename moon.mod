name = "yyqdbngt/moonbit_jwt"

version = "0.3.0"

readme = "README.md"

repository = "https://github.com/yyqdbngt/moonbit_jwt"

license = "MIT"

keywords = [ "jwt", "json-web-token", "auth", "hmac", "sha256" ]

preferred_target = "wasm-gc"

description = "A MoonBit library for JSON Web Token (JWT) creation and verification. Pure MoonBit HS256, HS384, and HS512 JWT signing, strict verification, and claim validation, with no FFI."

options(
  exclude: [
    ".github",
    ".gitignore",
    "AGENTS.md",
    "docs",
    "tests",
    "scripts",
    "*_wbtest.mbt",
  ],
)
