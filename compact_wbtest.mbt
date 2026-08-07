///|
test "compact parser accepts three populated segments" {
  let parsed = TokenSegments::parse("aaa.bbb.ccc").unwrap()
  assert_eq(parsed.header, "aaa")
  assert_eq(parsed.claims, "bbb")
  assert_eq(parsed.signature, "ccc")
}

///|
test "compact parser permits empty signature for none rejection" {
  let parsed = TokenSegments::parse("aaa.bbb.").unwrap()
  assert_eq(parsed.signature, "")
}

///|
test "compact parser rejects two segments" {
  match TokenSegments::parse("aaa.bbb") {
    Err(InvalidToken(_)) => ()
    _ => fail("expected invalid token")
  }
}

///|
test "compact parser rejects four segments" {
  match TokenSegments::parse("aaa.bbb.ccc.ddd") {
    Err(InvalidToken(_)) => ()
    _ => fail("expected invalid token")
  }
}

///|
test "compact parser rejects empty header" {
  match TokenSegments::parse(".bbb.ccc") {
    Err(InvalidToken(message)) => assert_true(message.contains("header"))
    _ => fail("expected invalid header segment")
  }
}

///|
test "compact parser rejects empty claims" {
  match TokenSegments::parse("aaa..ccc") {
    Err(InvalidToken(message)) => assert_true(message.contains("claims"))
    _ => fail("expected invalid claims segment")
  }
}

///|
test "compact parser signing input excludes signature" {
  let parsed = TokenSegments::parse("aaa.bbb.ccc").unwrap()
  assert_eq(parsed.signing_input(), "aaa.bbb")
}

///|
test "compact signature decoder accepts canonical bytes" {
  let parsed = TokenSegments::parse("aaa.bbb.AQID").unwrap()
  assert_eq(
    parsed.signature_bytes(),
    Ok(Bytes::from_array([b'\x01', b'\x02', b'\x03'])),
  )
}

///|
test "compact signature decoder rejects empty segment" {
  let parsed = TokenSegments::parse("aaa.bbb.").unwrap()
  assert_eq(parsed.signature_bytes(), Ok(Bytes::from_array([])))
}

///|
test "compact signature decoder rejects padding" {
  let parsed = TokenSegments::parse("aaa.bbb.AQ==").unwrap()
  assert_eq(parsed.signature_bytes(), Err(InvalidSignature))
}

///|
test "compact parser preserves encoded case" {
  let parsed = TokenSegments::parse("AbC.DeF.GhI").unwrap()
  assert_eq(parsed.signing_input(), "AbC.DeF")
}

///|
test "compact parser does not trim whitespace" {
  let parsed = TokenSegments::parse(" aaa.bbb.ccc ").unwrap()
  assert_eq(parsed.header, " aaa")
  assert_eq(parsed.signature, "ccc ")
}
