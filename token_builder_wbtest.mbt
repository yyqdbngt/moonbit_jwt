///|
test "token builder defaults to requested algorithm" {
  let builder = TokenBuilder::new(HS512)
  assert_eq(builder.header().algorithm(), HS512)
}

///|
test "token builder signs HS256" {
  let secret = @utf8.encode("builder-secret")
  let token = TokenBuilder::new(HS256).subject("user").sign(secret)
  assert_eq(verify_with_alg(token, secret), Ok(HS256))
}

///|
test "token builder signs HS384" {
  let secret = @utf8.encode("builder-secret")
  let token = TokenBuilder::new(HS384).subject("user").sign(secret)
  assert_eq(verify_with_alg(token, secret), Ok(HS384))
}

///|
test "token builder signs HS512" {
  let secret = @utf8.encode("builder-secret")
  let token = TokenBuilder::new(HS512).subject("user").sign(secret)
  assert_eq(verify_with_alg(token, secret), Ok(HS512))
}

///|
test "token builder carries key id" {
  let secret = @utf8.encode("builder-secret")
  let token = TokenBuilder::new(HS256).key_id("key-1").sign(secret)
  assert_eq(decode(token).unwrap().key_id(), Some("key-1"))
}

///|
test "token builder constructs identity claims" {
  let builder = TokenBuilder::new(HS256)
    .issuer("issuer")
    .subject("subject")
    .audience("api")
  let claims = RegisteredClaims::from_json(builder.claims_json()).unwrap()
  assert_eq(claims.issuer, Some("issuer"))
  assert_eq(claims.subject, Some("subject"))
  assert_eq(claims.audiences, ["api"])
}

///|
test "token builder constructs multiple audiences" {
  let claims = TokenBuilder::new(HS256)
    .audiences(["api", "billing"])
    .claims_json()
  assert_eq(RegisteredClaims::from_json(claims).unwrap().audiences, [
    "api", "billing",
  ])
}

///|
test "token builder constructs temporal claims" {
  let claims = TokenBuilder::new(HS256)
    .issued_at(100)
    .not_before(110)
    .expires_at(200)
    .claims_json()
  let registered = RegisteredClaims::from_json(claims).unwrap()
  assert_eq(registered.issued_at, Some(100))
  assert_eq(registered.not_before, Some(110))
  assert_eq(registered.expires_at, Some(200))
}

///|
test "token builder constructs JWT id" {
  let registered = RegisteredClaims::from_json(
    TokenBuilder::new(HS256).jwt_id("unique-1").claims_json(),
  ).unwrap()
  assert_eq(registered.jwt_id, Some("unique-1"))
}

///|
test "token builder constructs custom JSON claim" {
  let token = TokenBuilder::new(HS256)
    .claim("admin", Json::boolean(true))
    .sign(@utf8.encode("builder-secret"))
  assert_eq(decode(token).unwrap().get_bool_claim("admin"), Some(true))
}

///|
test "typed sign rejects array claims" {
  assert_eq(
    sign_json(
      JwtHeader::hs256(),
      Json::array([]),
      @utf8.encode("builder-secret"),
    ),
    Err(InvalidClaims("claims must be a JSON object")),
  )
}

///|
test "typed sign accepts object claims" {
  let result = sign_json(
    JwtHeader::hs256(),
    Json::empty_object(),
    @utf8.encode("builder-secret"),
  )
  match result {
    Ok(token) =>
      assert_eq(verify(token, @utf8.encode("builder-secret")), Ok(()))
    Err(_) => fail("expected signed token")
  }
}

///|
test "sign claims uses protected header algorithm" {
  let secret = @utf8.encode("builder-secret")
  let token = sign_claims(
    JwtHeader::hs512(),
    ClaimsBuilder::new().subject("user"),
    secret,
  )
  assert_eq(verify_with_alg(token, secret), Ok(HS512))
}
