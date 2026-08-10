///|
test "invalid token error message retains detail" {
  assert_eq(InvalidToken("three parts").message(), "invalid token: three parts")
}

///|
test "invalid signature has stable message" {
  assert_eq(InvalidSignature.message(), "invalid signature")
}

///|
test "invalid algorithm error retains detail" {
  assert_eq(InvalidAlgorithm("none").message(), "invalid algorithm: none")
}

///|
test "invalid header error retains detail" {
  assert_eq(
    InvalidHeader("missing alg").message(),
    "invalid header: missing alg",
  )
}

///|
test "invalid claims error retains detail" {
  assert_eq(InvalidClaims("bad aud").message(), "invalid claims: bad aud")
}

///|
test "expired error has stable message" {
  assert_eq(TokenExpired.message(), "token expired")
}

///|
test "not yet valid error has stable message" {
  assert_eq(TokenNotYetValid.message(), "token is not yet valid")
}

///|
test "future issuance error has stable message" {
  assert_eq(TokenIssuedInFuture.message(), "token was issued in the future")
}

///|
test "missing claim error names claim" {
  assert_eq(MissingClaim("exp").message(), "missing required claim: exp")
}

///|
test "invalid claim type error names claim" {
  assert_eq(InvalidClaimType("aud").message(), "invalid claim type: aud")
}
