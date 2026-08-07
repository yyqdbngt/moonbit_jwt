///|
test "constant time comparison accepts empty values" {
  assert_true(constant_time_equal(Bytes::from_array([]), Bytes::from_array([])))
}

///|
test "constant time comparison accepts equal values" {
  assert_true(
    constant_time_equal(@utf8.encode("secret"), @utf8.encode("secret")),
  )
}

///|
test "constant time comparison rejects first byte difference" {
  assert_true(
    !constant_time_equal(@utf8.encode("Secret"), @utf8.encode("secret")),
  )
}

///|
test "constant time comparison rejects last byte difference" {
  assert_true(
    !constant_time_equal(@utf8.encode("secreT"), @utf8.encode("secret")),
  )
}

///|
test "constant time comparison rejects shorter right value" {
  assert_true(
    !constant_time_equal(@utf8.encode("secret"), @utf8.encode("secre")),
  )
}

///|
test "constant time comparison rejects longer right value" {
  assert_true(
    !constant_time_equal(@utf8.encode("secret"), @utf8.encode("secret!")),
  )
}

///|
test "secret minimum accepts exact boundary" {
  assert_true(secret_has_minimum_length(@utf8.encode("12345678"), 8))
}

///|
test "secret minimum rejects below boundary" {
  assert_true(!secret_has_minimum_length(@utf8.encode("1234567"), 8))
}

///|
test "secret minimum accepts zero policy" {
  assert_true(secret_has_minimum_length(Bytes::from_array([]), 0))
}

///|
test "secret minimum rejects negative policy" {
  assert_true(!secret_has_minimum_length(@utf8.encode("secret"), -1))
}
