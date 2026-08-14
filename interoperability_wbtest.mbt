///|
fn interop_claims(algorithm : Algorithm) -> String {
  TokenBuilder::new(algorithm)
  |> TokenBuilder::issuer("https://issuer.example")
  |> TokenBuilder::subject("user-123")
  |> TokenBuilder::audiences(["api", "mobile"])
  |> TokenBuilder::issued_at(1700000000)
  |> TokenBuilder::not_before(1700000000)
  |> TokenBuilder::expires_at(1700003600)
  |> TokenBuilder::jwt_id("id-001")
  |> TokenBuilder::sign(@utf8.encode("interoperability-secret-32-bytes"))
}

///|
fn assert_interop_roundtrip(algorithm : Algorithm) -> Unit {
  let token = interop_claims(algorithm)
  let options = ValidationOptions::new(1700000100)
    |> ValidationOptions::with_algorithm(algorithm)
    |> ValidationOptions::with_issuer("https://issuer.example")
    |> ValidationOptions::with_audience("api")
    |> ValidationOptions::with_subject("user-123")
    |> ValidationOptions::require_expiration()
    |> ValidationOptions::require_issued_at()
  match validate(token, @utf8.encode("interoperability-secret-32-bytes"), options) {
    Ok(_) => ()
    Err(error) => fail("interop validation failed: " + error.message())
  }
}

///|
test "interop roundtrip HS256" { assert_interop_roundtrip(HS256) }
///|
test "interop roundtrip HS384" { assert_interop_roundtrip(HS384) }
///|
test "interop roundtrip HS512" { assert_interop_roundtrip(HS512) }

///|
test "interop tokens expose three nonempty segments" {
  for algorithm in [HS256, HS384, HS512] {
    let token = interop_claims(algorithm)
    match TokenSegments::parse(token) {
      Ok(segments) => {
        assert_true(segments.header != "")
        assert_true(segments.claims != "")
        assert_true(segments.signature != "")
      }
      Err(_) => fail("valid compact token did not parse")
    }
  }
}

///|
test "interop decode retains registered claims" {
  let token = interop_claims(HS256)
  match decode(token) {
    Ok(decoded) => {
      match decoded.issuer() { Some(value) => assert_true(value == "https://issuer.example"); None => fail("issuer missing") }
      match decoded.subject() { Some(value) => assert_true(value == "user-123"); None => fail("subject missing") }
      match decoded.jwt_id() { Some(value) => assert_true(value == "id-001"); None => fail("jti missing") }
      match decoded.expires_at() { Some(value) => assert_true(value == 1700003600); None => fail("exp missing") }
      match decoded.issued_at() { Some(value) => assert_true(value == 1700000000); None => fail("iat missing") }
      match decoded.not_before() { Some(value) => assert_true(value == 1700000000); None => fail("nbf missing") }
    }
    Err(error) => fail("decode failed: " + error.message())
  }
}

///|
test "interop key identifiers remain protected" {
  let token = TokenBuilder::new(HS512)
    |> TokenBuilder::key_id("rotation-2026-08")
    |> TokenBuilder::subject("service")
    |> TokenBuilder::expires_at(1900000000)
    |> TokenBuilder::sign(@utf8.encode("interoperability-secret-32-bytes"))
  match decode(token) {
    Ok(decoded) => match decoded.key_id() {
      Some(value) => assert_true(value == "rotation-2026-08")
      None => fail("kid missing")
    }
    Err(_) => fail("decode failed")
  }
}
