///|
fn parse_registered(json : String) -> Result[RegisteredClaims, JwtError] {
  let parsed = @json.parse(json) catch {
    _ => return Err(InvalidClaims("test JSON parse failed"))
  }
  RegisteredClaims::from_json(parsed)
}

///|
test "registered claims parse empty object" {
  assert_eq(parse_registered("{}"), Ok(RegisteredClaims::new()))
}

///|
test "registered claims parse all standard fields" {
  let claims = parse_registered(
    "{\"iss\":\"issuer\",\"sub\":\"subject\",\"aud\":\"api\",\"exp\":200,\"nbf\":100,\"iat\":90,\"jti\":\"id-1\"}",
  ).unwrap()
  assert_eq(claims.issuer, Some("issuer"))
  assert_eq(claims.subject, Some("subject"))
  assert_eq(claims.audiences, ["api"])
  assert_eq(claims.expires_at, Some(200))
  assert_eq(claims.not_before, Some(100))
  assert_eq(claims.issued_at, Some(90))
  assert_eq(claims.jwt_id, Some("id-1"))
}

///|
test "registered claims parse audience array" {
  let claims = parse_registered("{\"aud\":[\"api\",\"billing\"]}").unwrap()
  assert_eq(claims.audiences, ["api", "billing"])
  assert_true(claims.has_audience("billing"))
}

///|
test "registered claims preserve empty audience array" {
  let claims = parse_registered("{\"aud\":[]}").unwrap()
  assert_true(claims.audiences.is_empty())
}

///|
test "registered claims reject numeric audience" {
  match parse_registered("{\"aud\":7}") {
    Err(InvalidClaimType(message)) => assert_true(message.contains("aud"))
    _ => fail("expected audience type error")
  }
}

///|
test "registered claims reject mixed audience array" {
  match parse_registered("{\"aud\":[\"api\",7]}") {
    Err(InvalidClaimType(message)) => assert_true(message.contains("strings"))
    _ => fail("expected audience item type error")
  }
}

///|
test "registered claims reject fractional expiration" {
  match parse_registered("{\"exp\":1.5}") {
    Err(InvalidClaimType(message)) => assert_true(message.contains("integer"))
    _ => fail("expected expiration type error")
  }
}

///|
test "registered claims reject string expiration" {
  match parse_registered("{\"exp\":\"200\"}") {
    Err(InvalidClaimType(message)) => assert_true(message.contains("number"))
    _ => fail("expected expiration type error")
  }
}

///|
test "registered claims reject fractional issued at" {
  match parse_registered("{\"iat\":2.25}") {
    Err(InvalidClaimType(_)) => ()
    _ => fail("expected issued-at type error")
  }
}

///|
test "registered claims reject non-object payload" {
  match RegisteredClaims::from_json(Json::array([])) {
    Err(InvalidClaims(message)) => assert_true(message.contains("object"))
    _ => fail("expected claims object error")
  }
}

///|
test "registered claims reject numeric issuer" {
  match parse_registered("{\"iss\":9}") {
    Err(InvalidClaimType(message)) => assert_true(message.contains("iss"))
    _ => fail("expected issuer type error")
  }
}

///|
test "registered claims reject boolean subject" {
  match parse_registered("{\"sub\":true}") {
    Err(InvalidClaimType(message)) => assert_true(message.contains("sub"))
    _ => fail("expected subject type error")
  }
}

///|
test "registered claims reject numeric JWT id" {
  match parse_registered("{\"jti\":1}") {
    Err(InvalidClaimType(message)) => assert_true(message.contains("jti"))
    _ => fail("expected jti type error")
  }
}

///|
test "registered claims expiration uses leeway" {
  let claims = parse_registered("{\"exp\":100}").unwrap()
  assert_true(!claims.is_expired_at(105, 5))
  assert_true(claims.is_expired_at(106, 5))
}

///|
test "registered claims without expiration never expire by accessor" {
  assert_true(!RegisteredClaims::new().is_expired_at(999999, 0))
}

///|
test "registered claims not before uses leeway" {
  let claims = parse_registered("{\"nbf\":100}").unwrap()
  assert_true(!claims.is_not_yet_valid_at(95, 5))
  assert_true(claims.is_not_yet_valid_at(94, 5))
}

///|
test "registered claims audience membership is exact" {
  let claims = parse_registered("{\"aud\":[\"api-v1\"]}").unwrap()
  assert_true(claims.has_audience("api-v1"))
  assert_true(!claims.has_audience("api"))
}

///|
test "claims builder emits audience string array" {
  let json = ClaimsBuilder::new().audiences(["one", "two"]).to_json_string()
  assert_true(json.contains("[\"one\",\"two\"]"))
}

///|
test "claims builder emits custom string array" {
  let json = ClaimsBuilder::new()
    .set_strings("roles", ["admin", "reader"])
    .to_json_string()
  assert_true(json.contains("admin"))
  assert_true(json.contains("reader"))
}
