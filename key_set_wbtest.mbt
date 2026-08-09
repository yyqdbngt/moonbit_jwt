///|
fn keyed_token(
  key_id : String,
  algorithm : Algorithm,
  secret : String,
  claims : ClaimsBuilder,
) -> String {
  sign_claims(
    JwtHeader::new(algorithm).with_key_id(key_id),
    claims,
    @utf8.encode(secret),
  )
}

///|
test "key set starts empty" {
  let keys = KeySet::new()
  assert_true(!keys.contains("missing"))
  assert_eq(keys.get("missing"), None)
}

///|
test "key set adds and resolves exact id" {
  let key = SigningKey::new("key-1", @utf8.encode("secret"))
  let keys = KeySet::new().add(key)
  assert_true(keys.contains("key-1"))
  assert_eq(keys.get("key-1"), Some(key))
}

///|
test "key set lookup is case sensitive" {
  let keys = KeySet::new().add(SigningKey::new("Key-1", @utf8.encode("secret")))
  assert_true(keys.contains("Key-1"))
  assert_true(!keys.contains("key-1"))
}

///|
test "key set removal revokes key" {
  let keys = KeySet::new()
    .add(SigningKey::new("key-1", @utf8.encode("secret")))
    .remove("key-1")
  assert_true(!keys.contains("key-1"))
}

///|
test "key set replacement updates secret" {
  let keys = KeySet::new()
    .add(SigningKey::new("key-1", @utf8.encode("old")))
    .add(SigningKey::new("key-1", @utf8.encode("new")))
  assert_eq(keys.get("key-1").unwrap().secret, @utf8.encode("new"))
}

///|
test "key set verifies selected key" {
  let token = keyed_token("key-1", HS256, "secret", ClaimsBuilder::new())
  let keys = KeySet::new().add(SigningKey::new("key-1", @utf8.encode("secret")))
  assert_eq(verify_with_key_set(token, keys).unwrap().key_id(), Some("key-1"))
}

///|
test "key set rejects token without key id" {
  let token = sign_claims(
    JwtHeader::hs256(),
    ClaimsBuilder::new(),
    @utf8.encode("secret"),
  )
  match verify_with_key_set(token, KeySet::new()) {
    Err(InvalidHeader(message)) => assert_true(message.contains("kid"))
    _ => fail("expected missing kid rejection")
  }
}

///|
test "key set rejects empty key id" {
  let token = keyed_token("", HS256, "secret", ClaimsBuilder::new())
  match verify_with_key_set(token, KeySet::new()) {
    Err(InvalidHeader(message)) => assert_true(message.contains("kid"))
    _ => fail("expected empty kid rejection")
  }
}

///|
test "key set hides unknown key as signature failure" {
  let token = keyed_token("unknown", HS256, "secret", ClaimsBuilder::new())
  match verify_with_key_set(token, KeySet::new()) {
    Err(InvalidSignature) => ()
    _ => fail("expected unknown key rejection")
  }
}

///|
test "key set rejects wrong resolved secret" {
  let token = keyed_token("key-1", HS256, "correct", ClaimsBuilder::new())
  let keys = KeySet::new().add(SigningKey::new("key-1", @utf8.encode("wrong")))
  match verify_with_key_set(token, keys) {
    Err(InvalidSignature) => ()
    _ => fail("expected wrong key rejection")
  }
}

///|
test "key set algorithm pin accepts match" {
  let token = keyed_token("key-1", HS512, "secret", ClaimsBuilder::new())
  let keys = KeySet::new().add(
    SigningKey::new("key-1", @utf8.encode("secret")).with_algorithm(HS512),
  )
  match verify_with_key_set(token, keys) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
}

///|
test "key set algorithm pin rejects mismatch" {
  let token = keyed_token("key-1", HS384, "secret", ClaimsBuilder::new())
  let keys = KeySet::new().add(
    SigningKey::new("key-1", @utf8.encode("secret")).with_algorithm(HS256),
  )
  match verify_with_key_set(token, keys) {
    Err(InvalidAlgorithm(message)) => assert_true(message.contains("HS256"))
    _ => fail("expected key algorithm mismatch")
  }
}

///|
test "key set validation applies claims policy" {
  let token = keyed_token(
    "key-1",
    HS256,
    "secret",
    ClaimsBuilder::new().issuer("issuer").expires_at(200),
  )
  let keys = KeySet::new().add(SigningKey::new("key-1", @utf8.encode("secret")))
  let options = ValidationOptions::new(100)
    .with_issuer("issuer")
    .require_expiration()
  match validate_with_key_set(token, keys, options) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
}

///|
test "key set validation rejects expired token" {
  let token = keyed_token(
    "key-1",
    HS256,
    "secret",
    ClaimsBuilder::new().expires_at(99),
  )
  let keys = KeySet::new().add(SigningKey::new("key-1", @utf8.encode("secret")))
  assert_eq(
    validate_with_key_set(token, keys, ValidationOptions::new(100)),
    Err(TokenExpired),
  )
}

///|
test "key set validation enforces token length" {
  let token = keyed_token("key-1", HS256, "secret", ClaimsBuilder::new())
  let keys = KeySet::new().add(SigningKey::new("key-1", @utf8.encode("secret")))
  let options = ValidationOptions::new(100).with_token_length_limit(10)
  match validate_with_key_set(token, keys, options) {
    Err(InvalidToken(message)) => assert_true(message.contains("length"))
    _ => fail("expected length rejection")
  }
}
