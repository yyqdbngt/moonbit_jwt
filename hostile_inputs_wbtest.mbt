///|
test "compact parser rejects segment count variants" {
  let invalid = ["", ".", "..", "a.b", "a.b.c.d", "a", "a..c", ".b.c"]
  for token in invalid {
    match TokenSegments::parse(token) {
      Ok(_) => fail("invalid compact input accepted: " + token)
      Err(_) => ()
    }
  }
}

///|
test "base64url rejects forbidden alphabet and whitespace" {
  let invalid = ["a+b", "a/b", "a b", "a\nb", "a\tb", "====", "AA=", "AA=="]
  for value in invalid {
    assert_true(base64url_decode(value) == None)
  }
}

///|
test "verification rejects malformed protected JSON" {
  let claims = base64url_encode_str("{\"sub\":\"x\"}")
  let headers = ["null", "[]", "true", "{", "{\"typ\":\"JWT\"}"]
  for header in headers {
    let token = base64url_encode_str(header) + "." + claims + ".AAAA"
    match verify(token, @utf8.encode("secret")) {
      Ok(_) => fail("hostile protected header accepted")
      Err(_) => ()
    }
  }
}

///|
test "verification rejects non-object claims" {
  let headers = base64url_encode_str("{\"alg\":\"HS256\",\"typ\":\"JWT\"}")
  for claims in ["null", "[]", "true", "42", "\"text\""] {
    let token = headers + "." + base64url_encode_str(claims) + ".AAAA"
    match decode(token) {
      Ok(_) => fail("non-object claims accepted")
      Err(_) => ()
    }
  }
}

///|
test "critical extensions fail closed" {
  let headers = [
    "{\"alg\":\"HS256\",\"crit\":[\"custom\"],\"custom\":true}", "{\"alg\":\"HS256\",\"b64\":false}",
    "{\"alg\":\"none\"}", "{\"alg\":\"RS256\"}",
  ]
  let claims = base64url_encode_str("{\"sub\":\"x\"}")
  for header in headers {
    let token = base64url_encode_str(header) + "." + claims + ".AAAA"
    match verify(token, @utf8.encode("secret")) {
      Ok(_) => fail("unsupported JOSE mode accepted")
      Err(_) => ()
    }
  }
}

///|
test "wrong algorithm signature lengths are rejected" {
  let token = TokenBuilder::new(HS512)
    |> TokenBuilder::subject("x")
    |> TokenBuilder::sign(@utf8.encode("secret"))
  let parts = token.split(".").to_array()
  let shortened = parts[0] +
    "." +
    parts[1] +
    "." +
    base64url_encode(Bytes::make(32, 0))
  let shortened = shortened.to_owned()
  match verify(shortened, @utf8.encode("secret")) {
    Err(InvalidSignature) => ()
    _ => fail("truncated signature accepted")
  }
}
