///|
test "sha256 one byte vector" {
  assert_eq(
    sha256_hex("a"),
    "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
  )
}

///|
test "sha256 55 byte padding boundary" {
  assert_eq(
    sha256_hex("a".repeat(55)),
    "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
  )
}

///|
test "sha256 56 byte padding boundary" {
  assert_eq(
    sha256_hex("a".repeat(56)),
    "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
  )
}

///|
test "sha256 64 byte block boundary" {
  assert_eq(
    sha256_hex("a".repeat(64)),
    "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
  )
}

///|
test "sha256 65 byte block boundary" {
  assert_eq(
    sha256_hex("a".repeat(65)),
    "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
  )
}

///|
test "sha256 one thousand bytes" {
  assert_eq(
    sha256_hex("a".repeat(1000)),
    "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3",
  )
}

///|
test "sha384 one byte vector" {
  assert_eq(
    sha384_hex("a"),
    "54a59b9f22b0b80880d8427e548b7c23abd873486e1f035dce9cd697e85175033caa88e6d57bc35efae0b5afd3145f31",
  )
}

///|
test "sha384 111 byte padding boundary" {
  assert_eq(
    sha384_hex("a".repeat(111)),
    "3c37955051cb5c3026f94d551d5b5e2ac38d572ae4e07172085fed81f8466b8f90dc23a8ffcdea0b8d8e58e8fdacc80a",
  )
}

///|
test "sha384 112 byte padding boundary" {
  assert_eq(
    sha384_hex("a".repeat(112)),
    "187d4e07cb306103c69967bf544d0dfbe9042577599c73c330abc0cb64c61236d5ed565ee19119d8c31779a38f791fcd",
  )
}

///|
test "sha384 128 byte block boundary" {
  assert_eq(
    sha384_hex("a".repeat(128)),
    "edb12730a366098b3b2beac75a3bef1b0969b15c48e2163c23d96994f8d1bef760c7e27f3c464d3829f56c0d53808b0b",
  )
}

///|
test "sha384 one thousand bytes" {
  assert_eq(
    sha384_hex("a".repeat(1000)),
    "f54480689c6b0b11d0303285d9a81b21a93bca6ba5a1b4472765dca4da45ee328082d469c650cd3b61b16d3266ab8ced",
  )
}

///|
test "sha512 one byte vector" {
  assert_eq(
    sha512_hex("a"),
    "1f40fc92da241694750979ee6cf582f2d5d7d28e18335de05abc54d0560e0f5302860c652bf08d560252aa5e74210546f369fbbbce8c12cfc7957b2652fe9a75",
  )
}

///|
test "sha512 111 byte padding boundary" {
  assert_eq(
    sha512_hex("a".repeat(111)),
    "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
  )
}

///|
test "sha512 112 byte padding boundary" {
  assert_eq(
    sha512_hex("a".repeat(112)),
    "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
  )
}

///|
test "sha512 128 byte block boundary" {
  assert_eq(
    sha512_hex("a".repeat(128)),
    "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a243667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321",
  )
}

///|
test "sha512 one thousand bytes" {
  assert_eq(
    sha512_hex("a".repeat(1000)),
    "67ba5535a46e3f86dbfbed8cbbaf0125c76ed549ff8b0b9e03e0c88cf90fa634fa7b12b47d77b694de488ace8d9a65967dc96df599727d3292a8d9d447709c97",
  )
}
