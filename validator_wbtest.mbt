///|
test "validate accepts HS256 tokens" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::expires_at(2000000000)
    |> ClaimsBuilder::to_json_string()
  let token = sign_hs256(JwtHeader::hs256(), claims, @utf8.encode("secret"))
  match
    validate(token, @utf8.encode("secret"), ValidationOptions::new(1000000000)) {
    Ok(_) => ()
    Err(_) => fail("HS256 token should validate")
  }
}

///|
test "validate accepts HS384 tokens" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::expires_at(2000000000)
    |> ClaimsBuilder::to_json_string()
  let token = sign_hs384(JwtHeader::hs384(), claims, @utf8.encode("secret"))
  match
    validate(token, @utf8.encode("secret"), ValidationOptions::new(1000000000)) {
    Ok(_) => ()
    Err(_) => fail("HS384 token should validate")
  }
}

///|
test "validate accepts HS512 tokens" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::expires_at(2000000000)
    |> ClaimsBuilder::to_json_string()
  let token = sign_hs512(JwtHeader::hs512(), claims, @utf8.encode("secret"))
  match
    validate(token, @utf8.encode("secret"), ValidationOptions::new(1000000000)) {
    Ok(_) => ()
    Err(_) => fail("HS512 token should validate")
  }
}

///|
test "validate rejects a wrong secret" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::expires_at(2000000000)
    |> ClaimsBuilder::to_json_string()
  let token = sign_hs256(JwtHeader::hs256(), claims, @utf8.encode("secret"))
  match
    validate(
      token,
      @utf8.encode("other-secret"),
      ValidationOptions::new(1000000000),
    ) {
    Err(InvalidSignature) => ()
    _ => fail("wrong secret must be rejected")
  }
}

///|
test "validate with pinned algorithm accepts a matching token" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::expires_at(2000000000)
    |> ClaimsBuilder::to_json_string()
  let token = sign_hs256(JwtHeader::hs256(), claims, @utf8.encode("secret"))
  let opts = ValidationOptions::new(1000000000)
    |> ValidationOptions::with_algorithm(HS256)
  match validate(token, @utf8.encode("secret"), opts) {
    Ok(_) => ()
    _ => fail("matching pinned algorithm should validate")
  }
}

///|
test "validate with pinned algorithm rejects an algorithm mismatch" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::expires_at(2000000000)
    |> ClaimsBuilder::to_json_string()
  let token = sign_hs384(JwtHeader::hs384(), claims, @utf8.encode("secret"))
  let opts = ValidationOptions::new(1000000000)
    |> ValidationOptions::with_algorithm(HS256)
  match validate(token, @utf8.encode("secret"), opts) {
    Err(InvalidAlgorithm(_)) => ()
    _ => fail("pinned HS256 must reject an HS384 token")
  }
}

///|
test "validate rejects a token with alg none" {
  let header_b64 = base64url_encode_str("{\"alg\":\"none\",\"typ\":\"JWT\"}")
  let claims_b64 = base64url_encode_str("{\"sub\":\"x\"}")
  let token = header_b64 + "." + claims_b64 + "."
  match
    validate(token, @utf8.encode("secret"), ValidationOptions::new(1000000000)) {
    Err(InvalidAlgorithm(_)) => ()
    _ => fail("alg none must be rejected")
  }
}
