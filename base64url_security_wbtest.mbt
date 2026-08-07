///|
test "base64url encodes empty input" {
  assert_eq(base64url_encode(Bytes::from_array([])), "")
}

///|
test "base64url decodes empty input" {
  assert_eq(base64url_decode(""), Some(Bytes::from_array([])))
}

///|
test "base64url encodes one byte" {
  assert_eq(base64url_encode_str("f"), "Zg")
}

///|
test "base64url encodes two bytes" {
  assert_eq(base64url_encode_str("fo"), "Zm8")
}

///|
test "base64url encodes three bytes" {
  assert_eq(base64url_encode_str("foo"), "Zm9v")
}

///|
test "base64url encodes four bytes" {
  assert_eq(base64url_encode_str("foob"), "Zm9vYg")
}

///|
test "base64url encodes five bytes" {
  assert_eq(base64url_encode_str("fooba"), "Zm9vYmE")
}

///|
test "base64url encodes six bytes" {
  assert_eq(base64url_encode_str("foobar"), "Zm9vYmFy")
}

///|
test "base64url uses URL safe alphabet" {
  let bytes = Bytes::from_array([b'\xfb', b'\xff', b'\xfe'])
  assert_eq(base64url_encode(bytes), "-__-")
}

///|
test "base64url decodes URL safe alphabet" {
  assert_eq(
    base64url_decode("-__-"),
    Some(Bytes::from_array([b'\xfb', b'\xff', b'\xfe'])),
  )
}

///|
test "base64url rejects standard plus character" {
  assert_eq(base64url_decode("+w"), None)
}

///|
test "base64url rejects standard slash character" {
  assert_eq(base64url_decode("_w/"), None)
}

///|
test "base64url rejects padding" {
  assert_eq(base64url_decode("Zg=="), None)
}

///|
test "base64url rejects whitespace" {
  assert_eq(base64url_decode("Z g"), None)
  assert_eq(base64url_decode("Zg\n"), None)
}

///|
test "base64url rejects impossible single character length" {
  assert_eq(base64url_decode("A"), None)
}

///|
test "base64url rejects nonzero two-character pad bits" {
  assert_eq(base64url_decode("Zh"), None)
}

///|
test "base64url rejects nonzero three-character pad bits" {
  assert_eq(base64url_decode("Zm9"), None)
}

///|
test "base64url string decoder round trips Unicode" {
  let original = "MoonBit 月亮 🌙"
  let encoded = base64url_encode_str(original)
  assert_eq(base64url_decode_str(encoded), Some(original))
}

///|
test "base64url string decoder reports invalid alphabet" {
  assert_eq(base64url_decode_str("***"), None)
}
