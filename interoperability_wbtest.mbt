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
fn interop_roundtrip_valid(algorithm : Algorithm) -> Bool {
  let token = interop_claims(algorithm)
  let options = ValidationOptions::new(1700000100)
    |> ValidationOptions::with_algorithm(algorithm)
    |> ValidationOptions::with_issuer("https://issuer.example")
    |> ValidationOptions::with_audience("api")
    |> ValidationOptions::with_subject("user-123")
    |> ValidationOptions::require_expiration()
    |> ValidationOptions::require_issued_at()
  match
    validate(token, @utf8.encode("interoperability-secret-32-bytes"), options) {
    Ok(_) => true
    Err(_) => false
  }
}

///|
test "interop roundtrip HS256" {
  assert_true(interop_roundtrip_valid(HS256))
}

///|
test "interop roundtrip HS384" {
  assert_true(interop_roundtrip_valid(HS384))
}

///|
test "interop roundtrip HS512" {
  assert_true(interop_roundtrip_valid(HS512))
}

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
    Ok(decoded) =>
      match decoded.registered_claims() {
        Ok(registered) => {
          assert_true(registered.issuer == Some("https://issuer.example"))
          assert_true(registered.subject == Some("user-123"))
          assert_true(registered.jwt_id == Some("id-001"))
          assert_true(registered.expires_at == Some(1700003600))
          assert_true(registered.issued_at == Some(1700000000))
          assert_true(registered.not_before == Some(1700000000))
          assert_true(registered.has_audience("api"))
          assert_true(registered.has_audience("mobile"))
        }
        Err(_) => fail("registered claim parse failed")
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
    Ok(decoded) =>
      match decoded.key_id() {
        Some(value) => assert_true(value == "rotation-2026-08")
        None => fail("kid missing")
      }
    Err(_) => fail("decode failed")
  }
}
