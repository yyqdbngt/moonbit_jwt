///|
test "algorithm parser accepts exact registered names" {
  assert_true(Algorithm::parse("HS256") == Some(HS256))
  assert_true(Algorithm::parse("HS384") == Some(HS384))
  assert_true(Algorithm::parse("HS512") == Some(HS512))
}
///|
test "algorithm parser rejects aliases and case changes" {
  assert_true(Algorithm::parse("hs256") == None)
  assert_true(Algorithm::parse("HMAC-SHA256") == None)
  assert_true(Algorithm::parse("none") == None)
  assert_true(Algorithm::parse("") == None)
}
///|
test "claims builder supports remove and contains" {
  let claims = ClaimsBuilder::new() |> ClaimsBuilder::subject("before")
  assert_true(claims.contains(claim_sub))
  ignore(claims.remove(claim_sub))
  assert_false(claims.contains(claim_sub))
}
///|
test "claims builder returns inserted custom value" {
  let claims = ClaimsBuilder::new() |> ClaimsBuilder::set_string("role", "admin")
  match claims.get("role") {
    Some(String(value)) => assert_true(value == "admin")
    _ => fail("custom string missing")
  }
}
///|
test "key set replacement is deterministic" {
  let keys = KeySet::new()
    |> KeySet::add(SigningKey::new("active", @utf8.encode("old")))
    |> KeySet::add(SigningKey::new("active", @utf8.encode("new")))
  assert_true(keys.contains("active"))
  ignore(keys.remove("active"))
  assert_false(keys.contains("active"))
}
///|
test "compact parser preserves signing input exactly" {
  match TokenSegments::parse("aaa.bbb.ccc") {
    Ok(parts) => {
      assert_true(parts.signing_input() == "aaa.bbb")
      assert_true(parts.signature == "ccc")
    }
    Err(_) => fail("compact parse failed")
  }
}
///|
test "base64url string decode reports invalid UTF-8" {
  assert_true(base64url_decode_str("_w") == None)
}
///|
test "constant-time equality handles zero length" {
  assert_true(constant_time_equal(Bytes::new(), Bytes::new()))
}
///|
test "error messages are nonempty for every stable category" {
  let errors : Array[JwtError] = [
    InvalidToken("x"), InvalidSignature, InvalidAlgorithm("x"),
    InvalidHeader("x"), InvalidClaims("x"), TokenExpired,
    TokenNotYetValid, TokenIssuedInFuture, MissingClaim("x"),
    InvalidClaimType("x"),
  ]
  for error in errors { assert_true(error.message().length() > 0) }
}
