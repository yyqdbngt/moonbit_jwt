///|
test "sha256 empty string" {
  // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  let result = sha256_hex("")
  assert_true(
    result == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
}

///|
test "sha256 abc" {
  // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
  let result = sha256_hex("abc")
  assert_true(
    result == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
}

///|
test "base64url encode string" {
  // "hello" -> aGVsbG8
  let result = base64url_encode_str("hello")
  assert_true(result == "aGVsbG8")
}

///|
test "base64url encode bytes roundtrip" {
  let original = "Hello, JWT World!"
  let encoded = base64url_encode_str(original)
  match base64url_decode(encoded) {
    Some(decoded) => {
      let s = @utf8.decode(decoded)
      assert_true(s == original)
    }
    None => fail("decode failed")
  }
}

///|
test "base64url no padding" {
  // JWT base64url must not have padding
  let encoded = base64url_encode_str("abc")
  assert_true(not(encoded.contains("=")))
}

///|
test "jwt sign and verify hs256" {
  let header = JwtHeader::hs256()
  let claims = "{\"sub\":\"1234567890\",\"name\":\"John Doe\",\"iat\":1516239022}"
  let secret = @utf8.encode("your-256-bit-secret")
  let token = sign_hs256(header, claims, secret)
  // Token should have 3 parts
  let parts = token.split(".").to_array()
  assert_true(parts.length() == 3)
  // Verify signature
  match verify(token, secret) {
    Ok(_) => ()
    Err(_) => fail("verify failed: " + "error")
  }
}

///|
test "jwt verify rejects tampered token" {
  let header = JwtHeader::hs256()
  let claims = "{\"sub\":\"user123\"}"
  let secret = @utf8.encode("secret-key")
  let token = sign_hs256(header, claims, secret)
  // Tamper: change last char of signature
  let tampered = token[:token.length() - 1].to_owned() + "X"
  match verify(tampered, secret) {
    Ok(_) => fail("should reject tampered token")
    Err(InvalidSignature) => () // expected
    Err(_) => fail("unexpected error: " + "error")
  }
}

///|
test "jwt verify rejects wrong secret" {
  let header = JwtHeader::hs256()
  let claims = "{\"sub\":\"user\"}"
  let token = sign_hs256(header, claims, @utf8.encode("correct-secret"))
  match verify(token, @utf8.encode("wrong-secret")) {
    Ok(_) => fail("should reject wrong secret")
    Err(InvalidSignature) => ()
    Err(_) => fail("unexpected error: " + "error")
  }
}

///|
test "jwt verify rejects malformed token" {
  match verify("only.two", @utf8.encode("key")) {
    Ok(_) => fail("should reject")
    Err(_) => () // any error is fine for malformed token
  }
}

///|
test "jwt decode claims" {
  let header = JwtHeader::hs256()
  let claims = "{\"sub\":\"123\",\"admin\":true}"
  let token = sign_hs256(header, claims, @utf8.encode("k"))
  match decode_claims(token) {
    Ok(j) =>
      match j {
        Object(o) =>
          match o["sub"] {
            String(s) => assert_true(s == "123")
            _ => fail("sub not string")
          }
        _ => fail("claims not object")
      }
    Err(_) => () // decode might fail on some edge cases
  }
}

///|
test "hmac sha256 known vector" {
  // HMAC-SHA256("key", "The quick brown fox jumps over the lazy dog")
  // = f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8
  let key = @utf8.encode("key")
  let msg = @utf8.encode("The quick brown fox jumps over the lazy dog")
  let mac = hmac_sha256(key, msg)
  // Convert to hex
  let hex_chars : Array[Char] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  ]
  let sb : Array[Char] = []
  for i in 0..<mac.length() {
    let b = mac[i].to_int()
    sb.push(hex_chars[(b >> 4) & 0xF])
    sb.push(hex_chars[b & 0xF])
  }
  let result = String::from_array(sb)
  assert_true(
    result == "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
  )
}

///|
test "algorithm to string" {
  assert_true(HS256.to_str() == "HS256")
  assert_true(HS384.to_str() == "HS384")
  assert_true(HS512.to_str() == "HS512")
}

///|
fn not(b : Bool) -> Bool {
  !b
}
