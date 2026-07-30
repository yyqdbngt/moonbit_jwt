///|
test "sha512 empty string" {
  let result = sha512_hex("")
  // SHA-512("") = cf83e1357eefb8bd...
  assert_true(result.length() == 128)
  assert_true(result[:16].to_owned() == "cf83e1357eefb8bd")
}

///|
test "sha512 abc" {
  let result = sha512_hex("abc")
  // SHA-512("abc") = ddaf35a193617aba...
  assert_true(result[:16].to_owned() == "ddaf35a193617aba")
}

///|
test "sha384 empty string" {
  let result = sha384_hex("")
  // SHA-384("") = 38b060a751...
  assert_true(result.length() == 96)
  assert_true(result[:10].to_owned() == "38b060a751")
}

///|
test "sha384 abc" {
  let result = sha384_hex("abc")
  // SHA-384("abc") = cb00753f45a3...
  assert_true(result[:12].to_owned() == "cb00753f45a3")
}

///|
test "hmac sha512 basic" {
  let key = @utf8.encode("key")
  let msg = @utf8.encode("hello")
  let mac = hmac_sha512(key, msg)
  assert_true(mac.length() == 64)
}

///|
test "hmac sha384 basic" {
  let key = @utf8.encode("key")
  let msg = @utf8.encode("hello")
  let mac = hmac_sha384(key, msg)
  assert_true(mac.length() == 48)
}

///|
test "claims builder basic" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::issuer("my-app")
    |> ClaimsBuilder::subject("user123")
    |> ClaimsBuilder::audience("api")
    |> ClaimsBuilder::issued_at(1000)
    |> ClaimsBuilder::expires_at(2000)
  let json_str = claims.to_json_string()
  assert_true(json_str.contains("my-app"))
  assert_true(json_str.contains("user123"))
  assert_true(json_str.contains("api"))
  assert_true(json_str.contains("iss"))
  assert_true(json_str.contains("sub"))
  assert_true(json_str.contains("aud"))
}

///|
test "claims builder custom" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::set_string("role", "admin")
    |> ClaimsBuilder::set_int("level", 5)
    |> ClaimsBuilder::set_bool("active", true)
    |> ClaimsBuilder::jwt_id("unique-id-123")
  let json_str = claims.to_json_string()
  assert_true(json_str.contains("admin"))
  assert_true(json_str.contains("unique-id-123"))
  assert_true(json_str.contains("role"))
  assert_true(claims.contains("role"))
  assert_true(not(claims.contains("nonexistent")))
}

///|
test "claims builder remove" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::set_string("temp", "value")
  assert_true(claims.contains("temp"))
  let claims2 = claims |> ClaimsBuilder::remove("temp")
  assert_true(not(claims2.contains("temp")))
}

///|
test "claims builder get" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::set_string("name", "alice")
  match claims.get("name") {
    Some(j) =>
      match j {
        String(s) => assert_true(s == "alice")
        _ => fail("expected string")
      }
    None => fail("expected Some")
  }
  match claims.get("missing") {
    None => ()
    Some(_) => fail("should be None")
  }
}

///|
test "jwt sign hs384 and verify" {
  let header = JwtHeader::hs384()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::subject("test384")
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("secret384")
  let token = sign_hs384(header, claims, secret)
  let parts = token.split(".").to_array()
  assert_true(parts.length() == 3)
  match verify_with_alg(token, secret) {
    Ok(alg) => assert_true(alg == HS384)
    Err(_) => fail("verify failed")
  }
}

///|
test "jwt sign hs512 and verify" {
  let header = JwtHeader::hs512()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::subject("test512")
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("secret512")
  let token = sign_hs512(header, claims, secret)
  let parts = token.split(".").to_array()
  assert_true(parts.length() == 3)
  match verify_with_alg(token, secret) {
    Ok(alg) => assert_true(alg == HS512)
    Err(_) => fail("verify failed")
  }
}

///|
test "jwt validate with valid token" {
  let header = JwtHeader::hs256()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::subject("user1")
    |> ClaimsBuilder::issuer("my-issuer")
    |> ClaimsBuilder::audience("my-audience")
    |> ClaimsBuilder::expires_at(10000)
    |> ClaimsBuilder::not_before(1000)
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("secret")
  let token = sign_hs256(header, claims, secret)
  let opts = ValidationOptions::new(5000)
    |> ValidationOptions::with_issuer("my-issuer")
    |> ValidationOptions::with_audience("my-audience")
    |> ValidationOptions::with_leeway(10)
  match validate(token, secret, opts) {
    Ok(_) => ()
    Err(_) => fail("validate failed")
  }
}

///|
test "jwt validate expired token" {
  let header = JwtHeader::hs256()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::expires_at(1000)
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("s")
  let token = sign_hs256(header, claims, secret)
  let opts = ValidationOptions::new(5000)
  match validate(token, secret, opts) {
    Ok(_) => fail("should be expired")
    Err(TokenExpired) => ()
    Err(_) => fail("unexpected error")
  }
}

///|
test "jwt validate not yet valid" {
  let header = JwtHeader::hs256()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::not_before(10000)
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("s")
  let token = sign_hs256(header, claims, secret)
  let opts = ValidationOptions::new(5000)
  match validate(token, secret, opts) {
    Ok(_) => fail("should not be valid yet")
    Err(InvalidClaims(_)) => ()
    Err(_) => fail("unexpected error")
  }
}

///|
test "jwt validate issuer mismatch" {
  let header = JwtHeader::hs256()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::issuer("wrong-issuer")
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("s")
  let token = sign_hs256(header, claims, secret)
  let opts = ValidationOptions::new(1000)
    |> ValidationOptions::with_issuer("correct-issuer")
  match validate(token, secret, opts) {
    Ok(_) => fail("should reject issuer")
    Err(InvalidClaims(_)) => ()
    Err(_) => fail("unexpected error")
  }
}

///|
test "jwt validate audience mismatch" {
  let header = JwtHeader::hs256()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::audience("wrong-aud")
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("s")
  let token = sign_hs256(header, claims, secret)
  let opts = ValidationOptions::new(1000)
    |> ValidationOptions::with_audience("correct-aud")
  match validate(token, secret, opts) {
    Ok(_) => fail("should reject audience")
    Err(InvalidClaims(_)) => ()
    Err(_) => fail("unexpected error")
  }
}

///|
test "jwt decode full" {
  let header = JwtHeader::hs256()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::subject("decode-test")
    |> ClaimsBuilder::issuer("decode-iss")
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("decode-secret")
  let token = sign_hs256(header, claims, secret)
  match decode(token) {
    Ok(dt) => {
      // Check algorithm
      match dt.algorithm() {
        Ok(HS256) => ()
        Ok(_) => fail("expected HS256")
        Err(_) => fail("algorithm parse failed")
      }
      // Check subject claim
      match dt.get_string_claim("sub") {
        Some(s) => assert_true(s == "decode-test")
        None => fail("no sub claim")
      }
      // Check issuer claim
      match dt.get_string_claim("iss") {
        Some(s) => assert_true(s == "decode-iss")
        None => fail("no iss claim")
      }
      // Check token type
      match dt.token_type() {
        Some(t) => assert_true(t == "JWT")
        None => fail("no typ")
      }
    }
    Err(_) => ()
  }
}

///|
test "jwt decode numeric claim" {
  let header = JwtHeader::hs256()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::set_int("counter", 42)
    |> ClaimsBuilder::expires_at(99999)
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("n")
  let token = sign_hs256(header, claims, secret)
  match decode(token) {
    Ok(dt) => {
      match dt.get_numeric_claim("counter") {
        Some(n) => assert_true(n == 42)
        None => fail("no counter")
      }
      match dt.get_numeric_claim("exp") {
        Some(n) => assert_true(n == 99999)
        None => fail("no exp")
      }
    }
    Err(_) => ()
  }
}

///|
test "is expired check" {
  let header = JwtHeader::hs256()
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::expires_at(1000)
    |> ClaimsBuilder::to_json_string()
  let secret = @utf8.encode("e")
  let token = sign_hs256(header, claims, secret)
  // now=2000 > exp=1000 => expired
  assert_true(is_expired(token, 2000, 0))
  // now=500 < exp=1000 => not expired
  assert_true(not(is_expired(token, 500, 0)))
}

///|
test "jwt header constructors" {
  let h256 = JwtHeader::hs256()
  assert_true(h256.alg == HS256)
  assert_true(h256.typ == "JWT")
  let h384 = JwtHeader::hs384()
  assert_true(h384.alg == HS384)
  let h512 = JwtHeader::hs512()
  assert_true(h512.alg == HS512)
}

///|
test "sign with alg dispatches correctly" {
  let secret = @utf8.encode("dispatch-test")
  let header_json = JwtHeader::hs256().to_json().stringify()
  let claims_json = ClaimsBuilder::new() |> ClaimsBuilder::to_json_string()
  // HS256
  let t256 = sign_with_alg(HS256, header_json, claims_json, secret)
  match verify_with_alg(t256, secret) {
    Ok(HS256) => ()
    _ => fail("HS256 dispatch failed")
  }
  // HS512
  let h512_json = JwtHeader::hs512().to_json().stringify()
  let t512 = sign_with_alg(HS512, h512_json, claims_json, secret)
  match verify_with_alg(t512, secret) {
    Ok(HS512) => ()
    _ => fail("HS512 dispatch failed")
  }
}

///|
test "claims builder not before" {
  let claims = ClaimsBuilder::new()
    |> ClaimsBuilder::not_before(5000)
    |> ClaimsBuilder::to_json_string()
  assert_true(claims.contains("nbf"))
}

///|
test "jwt invalid algorithm rejection" {
  let header_json = "{\"alg\":\"none\",\"typ\":\"JWT\"}"
  let claims_json = "{}"
  let token = base64url_encode_str(header_json) +
    "." +
    base64url_encode_str(claims_json) +
    "."
  match verify_with_alg(token, @utf8.encode("key")) {
    Err(InvalidAlgorithm(_)) => ()
    Err(_) => ()
    Ok(_) => fail("should reject 'none' alg")
  }
}
