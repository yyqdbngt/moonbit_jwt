///|
fn raw_compact(header : String, claims : String, signature : String) -> String {
  base64url_encode_str(header) +
  "." +
  base64url_encode_str(claims) +
  "." +
  signature
}

///|
test "decoder rejects header that is not JSON" {
  match decode(raw_compact("not-json", "{}", "AA")) {
    Err(InvalidHeader(message)) => assert_true(message.contains("JSON"))
    _ => fail("expected invalid header JSON")
  }
}

///|
test "decoder rejects header JSON array" {
  match decode(raw_compact("[]", "{}", "AA")) {
    Err(InvalidHeader(message)) => assert_true(message.contains("object"))
    _ => fail("expected header object")
  }
}

///|
test "decoder rejects claims that are not JSON" {
  match decode(raw_compact("{\"alg\":\"HS256\"}", "bad", "AA")) {
    Err(InvalidClaims(message)) => assert_true(message.contains("JSON"))
    _ => fail("expected invalid claims JSON")
  }
}

///|
test "decoder rejects claims JSON array" {
  match decode(raw_compact("{\"alg\":\"HS256\"}", "[]", "AA")) {
    Err(InvalidClaims(message)) => assert_true(message.contains("object"))
    _ => fail("expected claims object")
  }
}

///|
test "decoder rejects invalid signature alphabet" {
  match decode(raw_compact("{\"alg\":\"HS256\"}", "{}", "***")) {
    Err(InvalidToken(message)) => assert_true(message.contains("signature"))
    _ => fail("expected invalid signature encoding")
  }
}

///|
test "decoded algorithm reports missing field without abort" {
  let decoded = decode(raw_compact("{}", "{}", "AA")).unwrap()
  match decoded.algorithm() {
    Err(InvalidHeader(message)) => assert_true(message.contains("required"))
    _ => fail("expected missing algorithm")
  }
}

///|
test "decoded key id safely handles missing field" {
  let decoded = decode(raw_compact("{\"alg\":\"HS256\"}", "{}", "AA")).unwrap()
  assert_eq(decoded.key_id(), None)
}

///|
test "decoded token type safely handles wrong field type" {
  let decoded = decode(raw_compact("{\"alg\":\"HS256\",\"typ\":7}", "{}", "AA")).unwrap()
  assert_eq(decoded.token_type(), None)
}

///|
test "decoded string claim safely handles missing field" {
  let decoded = decode(raw_compact("{\"alg\":\"HS256\"}", "{}", "AA")).unwrap()
  assert_eq(decoded.get_string_claim("missing"), None)
}

///|
test "decoded numeric claim rejects fractional number" {
  let decoded = decode(
    raw_compact("{\"alg\":\"HS256\"}", "{\"count\":1.5}", "AA"),
  ).unwrap()
  assert_eq(decoded.get_numeric_claim("count"), None)
}

///|
test "decoded boolean claim reads true" {
  let decoded = decode(
    raw_compact("{\"alg\":\"HS256\"}", "{\"admin\":true}", "AA"),
  ).unwrap()
  assert_eq(decoded.get_bool_claim("admin"), Some(true))
}

///|
test "decoded boolean claim reads false" {
  let decoded = decode(
    raw_compact("{\"alg\":\"HS256\"}", "{\"admin\":false}", "AA"),
  ).unwrap()
  assert_eq(decoded.get_bool_claim("admin"), Some(false))
}

///|
test "decoded boolean claim rejects string" {
  let decoded = decode(
    raw_compact("{\"alg\":\"HS256\"}", "{\"admin\":\"false\"}", "AA"),
  ).unwrap()
  assert_eq(decoded.get_bool_claim("admin"), None)
}

///|
test "decoded raw claim returns structured JSON" {
  let decoded = decode(
    raw_compact("{\"alg\":\"HS256\"}", "{\"profile\":{\"name\":\"Ada\"}}", "AA"),
  ).unwrap()
  assert_true(decoded.get_claim("profile").unwrap().stringify().contains("Ada"))
}

///|
test "decoded registered claims report wrong type" {
  let decoded = decode(
    raw_compact("{\"alg\":\"HS256\"}", "{\"exp\":\"soon\"}", "AA"),
  ).unwrap()
  match decoded.registered_claims() {
    Err(InvalidClaimType(message)) => assert_true(message.contains("exp"))
    _ => fail("expected registered claim type error")
  }
}
