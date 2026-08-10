///|
fn digest_hex(bytes : Bytes) -> String {
  let alphabet : Array[Char] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  ]
  let output : Array[Char] = []
  for byte in bytes {
    let value = byte.to_int()
    output.push(alphabet[(value >> 4) & 15])
    output.push(alphabet[value & 15])
  }
  String::from_array(output)
}

///|
test "HMAC SHA256 empty key and message" {
  assert_eq(
    digest_hex(hmac_sha256(@utf8.encode(""), @utf8.encode(""))),
    "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
  )
}

///|
test "HMAC SHA256 key and empty message" {
  assert_eq(
    digest_hex(hmac_sha256(@utf8.encode("key"), @utf8.encode(""))),
    "5d5d139563c95b5967b9bd9a8c9b233a9dedb45072794cd232dc1b74832607d0",
  )
}

///|
test "HMAC SHA256 empty key with message" {
  assert_eq(
    digest_hex(hmac_sha256(@utf8.encode(""), @utf8.encode("message"))),
    "eb08c1f56d5ddee07f7bdf80468083da06b64cf4fac64fe3a90883df5feacae4",
  )
}

///|
test "HMAC SHA256 hashes long key" {
  assert_eq(
    digest_hex(
      hmac_sha256(@utf8.encode("a".repeat(100)), @utf8.encode("message")),
    ),
    "5d6dec63ceb9204725536c0672fc6fa66a6043d319a8ea291e1c126e2edfb700",
  )
}

///|
test "HMAC SHA256 handles long message" {
  assert_eq(
    digest_hex(hmac_sha256(@utf8.encode("key"), @utf8.encode("a".repeat(200)))),
    "c4b4cbc1820e3b38f721e087a109495e5be7e58eba4e608758a62acf7d7e5341",
  )
}

///|
test "HMAC SHA384 empty key and message" {
  assert_eq(
    digest_hex(hmac_sha384(@utf8.encode(""), @utf8.encode(""))),
    "6c1f2ee938fad2e24bd91298474382ca218c75db3d83e114b3d4367776d14d3551289e75e8209cd4b792302840234adc",
  )
}

///|
test "HMAC SHA384 key and empty message" {
  assert_eq(
    digest_hex(hmac_sha384(@utf8.encode("key"), @utf8.encode(""))),
    "99f44bb4e73c9d0ef26533596c8d8a32a5f8c10a9b997d30d89a7e35ba1ccf200b985f72431202b891fe350da410e43f",
  )
}

///|
test "HMAC SHA384 empty key with message" {
  assert_eq(
    digest_hex(hmac_sha384(@utf8.encode(""), @utf8.encode("message"))),
    "a1302a8028a419bb834bfae53c5e98ab48e07aed9ef8b980a821df28685902003746ade315072edd8ce009a1d23705ec",
  )
}

///|
test "HMAC SHA384 hashes long key" {
  assert_eq(
    digest_hex(
      hmac_sha384(@utf8.encode("a".repeat(100)), @utf8.encode("message")),
    ),
    "dd3a2b7a00b8e01d170416bdcbc3006da10a238dfdd4ee7b872ae832817ec4dc004d3147857f5b560287813067f06ef3",
  )
}

///|
test "HMAC SHA384 handles long message" {
  assert_eq(
    digest_hex(hmac_sha384(@utf8.encode("key"), @utf8.encode("a".repeat(200)))),
    "6ee5899895000f59f4818ca5c9944c23eb2cf4691344ebd4679abd052b03721e5eb291b64dd34856b8808774deb4d9d9",
  )
}

///|
test "HMAC SHA512 empty key and message" {
  assert_eq(
    digest_hex(hmac_sha512(@utf8.encode(""), @utf8.encode(""))),
    "b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac6730c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47",
  )
}

///|
test "HMAC SHA512 key and empty message" {
  assert_eq(
    digest_hex(hmac_sha512(@utf8.encode("key"), @utf8.encode(""))),
    "84fa5aa0279bbc473267d05a53ea03310a987cecc4c1535ff29b6d76b8f1444a728df3aadb89d4a9a6709e1998f373566e8f824a8ca93b1821f0b69bc2a2f65e",
  )
}

///|
test "HMAC SHA512 empty key with message" {
  assert_eq(
    digest_hex(hmac_sha512(@utf8.encode(""), @utf8.encode("message"))),
    "08fce52f6395d59c2a3fb8abb281d74ad6f112b9a9c787bcea290d94dadbc82b2ca3e5e12bf2277c7fedbb0154d5493e41bb7459f63c8e39554ea3651b812492",
  )
}

///|
test "HMAC SHA512 hashes long key" {
  assert_eq(
    digest_hex(
      hmac_sha512(@utf8.encode("a".repeat(100)), @utf8.encode("message")),
    ),
    "ccbace8cb116d4363d02526a3466bc4a1bf1f86697a7a8641dd509dd4d652c0931bc1870ef60a5429283ca512a7dbbeda94aa104bc7551ccb0ea83d5019455c2",
  )
}

///|
test "HMAC SHA512 handles long message" {
  assert_eq(
    digest_hex(hmac_sha512(@utf8.encode("key"), @utf8.encode("a".repeat(200)))),
    "32bb95391e2bfd9bfe4a4b19cc41196507b2e19bc9f24c04d03daacdb199700b60b8c0f5eecb3ab48e2d312dae7a841a521fe97f81ab3f7af9da895d71463991",
  )
}
