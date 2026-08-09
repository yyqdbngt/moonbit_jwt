///|
fn policy_token(claims : ClaimsBuilder, secret : String) -> String {
  sign_claims(JwtHeader::hs256(), claims, @utf8.encode(secret))
}

///|
test "validation requires expiration when configured" {
  let token = policy_token(ClaimsBuilder::new().subject("user"), "secret")
  let options = ValidationOptions::new(100).require_expiration()
  assert_eq(
    validate(token, @utf8.encode("secret"), options),
    Err(MissingClaim("exp")),
  )
}

///|
test "validation accepts required expiration" {
  let token = policy_token(ClaimsBuilder::new().expires_at(101), "secret")
  let options = ValidationOptions::new(100).require_expiration()
  match validate(token, @utf8.encode("secret"), options) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
}

///|
test "validation requires issued at when configured" {
  let token = policy_token(ClaimsBuilder::new().expires_at(200), "secret")
  let options = ValidationOptions::new(100).require_issued_at()
  assert_eq(
    validate(token, @utf8.encode("secret"), options),
    Err(MissingClaim("iat")),
  )
}

///|
test "validation rejects issued at in future" {
  let token = policy_token(ClaimsBuilder::new().issued_at(111), "secret")
  let options = ValidationOptions::new(100).with_leeway(10)
  assert_eq(
    validate(token, @utf8.encode("secret"), options),
    Err(TokenIssuedInFuture),
  )
}

///|
test "validation accepts issued at at leeway boundary" {
  let token = policy_token(ClaimsBuilder::new().issued_at(110), "secret")
  let options = ValidationOptions::new(100).with_leeway(10)
  match validate(token, @utf8.encode("secret"), options) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
}

///|
test "validation maximum age requires issued at" {
  let token = policy_token(ClaimsBuilder::new(), "secret")
  let options = ValidationOptions::new(100).with_max_age(60)
  assert_eq(
    validate(token, @utf8.encode("secret"), options),
    Err(MissingClaim("iat")),
  )
}

///|
test "validation rejects token beyond maximum age" {
  let token = policy_token(ClaimsBuilder::new().issued_at(10), "secret")
  let options = ValidationOptions::new(100).with_max_age(60)
  match validate(token, @utf8.encode("secret"), options) {
    Err(InvalidClaims(message)) => assert_true(message.contains("maximum age"))
    _ => fail("expected maximum age rejection")
  }
}

///|
test "validation maximum age honors leeway" {
  let token = policy_token(ClaimsBuilder::new().issued_at(30), "secret")
  let options = ValidationOptions::new(100).with_max_age(60).with_leeway(10)
  match validate(token, @utf8.encode("secret"), options) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
}

///|
test "validation accepts matching audience in array" {
  let token = policy_token(
    ClaimsBuilder::new().audiences(["api", "billing"]),
    "secret",
  )
  let options = ValidationOptions::new(100).with_audience("billing")
  match validate(token, @utf8.encode("secret"), options) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
}

///|
test "validation rejects absent expected audience" {
  let token = policy_token(ClaimsBuilder::new(), "secret")
  let options = ValidationOptions::new(100).with_audience("api")
  match validate(token, @utf8.encode("secret"), options) {
    Err(InvalidClaims(message)) => assert_true(message.contains("none"))
    _ => fail("expected missing audience")
  }
}

///|
test "validation accepts matching subject" {
  let token = policy_token(ClaimsBuilder::new().subject("user-1"), "secret")
  let options = ValidationOptions::new(100).with_subject("user-1")
  match validate(token, @utf8.encode("secret"), options) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
}

///|
test "validation rejects mismatched subject" {
  let token = policy_token(ClaimsBuilder::new().subject("user-1"), "secret")
  let options = ValidationOptions::new(100).with_subject("user-2")
  match validate(token, @utf8.encode("secret"), options) {
    Err(InvalidClaims(message)) => assert_true(message.contains("subject"))
    _ => fail("expected subject mismatch")
  }
}

///|
test "validation clamps negative leeway to zero" {
  assert_eq(ValidationOptions::new(100).with_leeway(-5).leeway, 0)
}

///|
test "validation clamps negative maximum age to zero" {
  assert_eq(ValidationOptions::new(100).with_max_age(-5).max_age, Some(0))
}

///|
test "validation enforces token length limit" {
  let token = policy_token(ClaimsBuilder::new(), "secret")
  let options = ValidationOptions::new(100).with_token_length_limit(5)
  match validate(token, @utf8.encode("secret"), options) {
    Err(InvalidToken(message)) => assert_true(message.contains("length"))
    _ => fail("expected token length rejection")
  }
}

///|
test "validation token limit clamps to one" {
  assert_eq(
    ValidationOptions::new(100).with_token_length_limit(0).max_token_length,
    1,
  )
}

///|
test "validation enforces minimum secret length" {
  let token = policy_token(ClaimsBuilder::new(), "short")
  let options = ValidationOptions::new(100).with_minimum_secret_length(32)
  assert_eq(
    validate(token, @utf8.encode("short"), options),
    Err(InvalidSignature),
  )
}

///|
test "validation accepts secret at configured minimum" {
  let secret = "12345678901234567890123456789012"
  let token = policy_token(ClaimsBuilder::new(), secret)
  let options = ValidationOptions::new(100).with_minimum_secret_length(32)
  match validate(token, @utf8.encode(secret), options) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
}

///|
test "validation rejects fractional NumericDate" {
  let token = sign_hs256(
    JwtHeader::hs256(),
    "{\"exp\":100.5}",
    @utf8.encode("secret"),
  )
  match validate(token, @utf8.encode("secret"), ValidationOptions::new(50)) {
    Err(InvalidClaimType(message)) => assert_true(message.contains("integer"))
    _ => fail("expected fractional date rejection")
  }
}
