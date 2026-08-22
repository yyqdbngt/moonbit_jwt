///|
test "algorithm parser accepts exact registered names" {
  assert_true(Algorithm::from_str("HS256") == Ok(HS256))
  assert_true(Algorithm::from_str("HS384") == Ok(HS384))
  assert_true(Algorithm::from_str("HS512") == Ok(HS512))
}

///|
test "algorithm parser rejects aliases and case changes" {
  assert_true(Algorithm::from_str("hs256") is Err(_))
  assert_true(Algorithm::from_str("HMAC-SHA256") is Err(_))
  assert_true(Algorithm::from_str("none") is Err(_))
  assert_true(Algorithm::from_str("") is Err(_))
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
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::set_string("role", "admin")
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
test "base64url string decode returns canonical text" {
  assert_true(base64url_decode_str("aGVsbG8") == Some("hello"))
}

///|
test "constant-time equality handles zero length" {
  assert_true(constant_time_equal(Bytes::new(0), Bytes::new(0)))
}

///|
test "error messages are nonempty for every stable category" {
  let errors : Array[JwtError] = [
    InvalidToken("x"),
    InvalidSignature,
    InvalidAlgorithm("x"),
    InvalidHeader("x"),
    InvalidClaims("x"),
    TokenExpired,
    TokenNotYetValid,
    TokenIssuedInFuture,
    MissingClaim("x"),
    InvalidClaimType("x"),
  ]
  for error in errors {
    assert_true(error.message().length() > 0)
  }
}
