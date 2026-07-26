///|
/// Compute HMAC-SHA256 (RFC 2104) and return raw 32-byte digest.
pub fn hmac_sha256(key : Bytes, message : Bytes) -> Bytes {
  let block_size = 64
  // If key longer than block size, hash it
  let actual_key = if key.length() > block_size { sha256(key) } else { key }
  // Pad key to block size
  let k : Array[Byte] = actual_key.to_array()
  while k.length() < block_size {
    k.push(b'\x00')
  }
  let key_bytes = Bytes::from_array(k)
  // ipad and opad
  let ipad : Array[Byte] = Array::make(block_size, b'\x00')
  let opad : Array[Byte] = Array::make(block_size, b'\x00')
  for i in 0..<block_size {
    ipad[i] = (key_bytes[i].to_int() ^ 0x36).to_byte()
    opad[i] = (key_bytes[i].to_int() ^ 0x5C).to_byte()
  }
  // inner = H(ipad || message)
  let inner_hasher = Sha256::new()
  inner_hasher.write(Bytes::from_array(ipad))
  inner_hasher.write(message)
  let inner = inner_hasher.finalize()
  // outer = H(opad || inner)
  let outer_hasher = Sha256::new()
  outer_hasher.write(Bytes::from_array(opad))
  outer_hasher.write(inner)
  outer_hasher.finalize()
}
