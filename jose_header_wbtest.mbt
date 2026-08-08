///|
fn token_with_header_json(header : String) -> String {
  sign(HS256, header, "{}", @utf8.encode("header-test-secret"))
}

///|
test "JOSE header accepts HS256" {
  assert_eq(
    verify_with_alg(
      token_with_header_json("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"),
      @utf8.encode("header-test-secret"),
    ),
    Ok(HS256),
  )
}

///|
test "JOSE header accepts empty critical array" {
  assert_eq(
    verify_with_alg(
      token_with_header_json("{\"alg\":\"HS256\",\"crit\":[]}"),
      @utf8.encode("header-test-secret"),
    ),
    Ok(HS256),
  )
}

///|
test "JOSE header rejects unsupported critical parameter" {
  let token = token_with_header_json(
    "{\"alg\":\"HS256\",\"crit\":[\"example\"],\"example\":true}",
  )
  match verify(token, @utf8.encode("header-test-secret")) {
    Err(InvalidHeader(message)) => assert_true(message.contains("critical"))
    _ => fail("expected critical header rejection")
  }
}

///|
test "JOSE header rejects non-array critical value" {
  let token = token_with_header_json("{\"alg\":\"HS256\",\"crit\":\"x\"}")
  match verify(token, @utf8.encode("header-test-secret")) {
    Err(InvalidHeader(_)) => ()
    _ => fail("expected invalid critical header")
  }
}

///|
test "JOSE header rejects unencoded payload mode" {
  let token = token_with_header_json("{\"alg\":\"HS256\",\"b64\":false}")
  match verify(token, @utf8.encode("header-test-secret")) {
    Err(InvalidHeader(message)) => assert_true(message.contains("unencoded"))
    _ => fail("expected b64 false rejection")
  }
}

///|
test "JOSE header accepts explicit b64 true" {
  assert_eq(
    verify_with_alg(
      token_with_header_json("{\"alg\":\"HS256\",\"b64\":true}"),
      @utf8.encode("header-test-secret"),
    ),
    Ok(HS256),
  )
}

///|
test "JOSE header rejects non-boolean b64" {
  let token = token_with_header_json("{\"alg\":\"HS256\",\"b64\":\"true\"}")
  match verify(token, @utf8.encode("header-test-secret")) {
    Err(InvalidHeader(message)) => assert_true(message.contains("boolean"))
    _ => fail("expected invalid b64 type")
  }
}

///|
test "JOSE header rejects missing algorithm" {
  let token = token_with_header_json("{\"typ\":\"JWT\"}")
  match verify(token, @utf8.encode("header-test-secret")) {
    Err(InvalidHeader(message)) => assert_true(message.contains("required"))
    _ => fail("expected missing algorithm")
  }
}

///|
test "JOSE header rejects numeric algorithm" {
  let token = token_with_header_json("{\"alg\":256}")
  match verify(token, @utf8.encode("header-test-secret")) {
    Err(InvalidHeader(message)) => assert_true(message.contains("string"))
    _ => fail("expected algorithm type error")
  }
}

///|
test "JOSE header rejects none algorithm" {
  let token = token_with_header_json("{\"alg\":\"none\"}")
  match verify(token, @utf8.encode("header-test-secret")) {
    Err(InvalidAlgorithm("none")) => ()
    _ => fail("expected none rejection")
  }
}

///|
test "JOSE header rejects asymmetric algorithm" {
  let token = token_with_header_json("{\"alg\":\"RS256\"}")
  match verify(token, @utf8.encode("header-test-secret")) {
    Err(InvalidAlgorithm("RS256")) => ()
    _ => fail("expected unsupported asymmetric algorithm")
  }
}

///|
test "JOSE header builder carries key id" {
  let header = JwtHeader::hs256().with_key_id("rotation-2026")
  assert_eq(header.key_id(), Some("rotation-2026"))
  assert_eq(header.algorithm(), HS256)
}

///|
test "JOSE header builder defaults JWT type" {
  assert_eq(JwtHeader::new(HS512).token_type(), "JWT")
}

///|
test "JOSE header builder permits explicit type" {
  let header = JwtHeader::hs384().with_type("at+jwt")
  assert_eq(header.token_type(), "at+jwt")
}
