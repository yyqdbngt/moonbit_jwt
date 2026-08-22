///|
fn temporal_token(exp : Int, nbf : Int, iat : Int) -> String {
  TokenBuilder::new(HS256)
  |> TokenBuilder::expires_at(exp)
  |> TokenBuilder::not_before(nbf)
  |> TokenBuilder::issued_at(iat)
  |> TokenBuilder::sign(@utf8.encode("temporal-test-secret"))
}

///|
test "expiration is inclusive at exact NumericDate" {
  let token = temporal_token(1000, 900, 900)
  match
    validate(
      token,
      @utf8.encode("temporal-test-secret"),
      ValidationOptions::new(1000),
    ) {
    Ok(_) => ()
    Err(_) => fail("token is valid at exp")
  }
}

///|
test "expiration rejects the next second" {
  let token = temporal_token(1000, 900, 900)
  match
    validate(
      token,
      @utf8.encode("temporal-test-secret"),
      ValidationOptions::new(1001),
    ) {
    Err(TokenExpired) => ()
    _ => fail("token must expire after exp")
  }
}

///|
test "expiration leeway covers configured skew" {
  let token = temporal_token(1000, 900, 900)
  let options = ValidationOptions::new(1030)
    |> ValidationOptions::with_leeway(30)
  match validate(token, @utf8.encode("temporal-test-secret"), options) {
    Ok(_) => ()
    _ => fail("leeway should cover boundary")
  }
}

///|
test "not-before is inclusive at exact NumericDate" {
  let token = temporal_token(1200, 1000, 900)
  match
    validate(
      token,
      @utf8.encode("temporal-test-secret"),
      ValidationOptions::new(1000),
    ) {
    Ok(_) => ()
    _ => fail("token is valid at nbf")
  }
}

///|
test "not-before rejects one second early" {
  let token = temporal_token(1200, 1000, 900)
  match
    validate(
      token,
      @utf8.encode("temporal-test-secret"),
      ValidationOptions::new(999),
    ) {
    Err(InvalidClaims(_)) => ()
    _ => fail("token must not validate before nbf")
  }
}

///|
test "issued-at allows configured future skew" {
  let token = temporal_token(1200, 900, 1010)
  let options = ValidationOptions::new(1000)
    |> ValidationOptions::with_leeway(10)
  match validate(token, @utf8.encode("temporal-test-secret"), options) {
    Ok(_) => ()
    _ => fail("iat at leeway boundary should pass")
  }
}

///|
test "maximum age is inclusive at boundary" {
  let token = temporal_token(2000, 900, 1000)
  let options = ValidationOptions::new(1100)
    |> ValidationOptions::with_max_age(100)
  match validate(token, @utf8.encode("temporal-test-secret"), options) {
    Ok(_) => ()
    _ => fail("maximum age boundary should pass")
  }
}

///|
test "negative leeway is normalized to zero" {
  let token = temporal_token(1000, 900, 900)
  let options = ValidationOptions::new(1001)
    |> ValidationOptions::with_leeway(-10)
  match validate(token, @utf8.encode("temporal-test-secret"), options) {
    Err(TokenExpired) => ()
    _ => fail("negative leeway must not extend lifetime")
  }
}
