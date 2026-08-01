///|
/// Compare two byte strings without returning early on content differences.
///
/// The loop always covers the longer input and folds both length and content
/// differences into one accumulator. Runtime and compiler behavior still matter,
/// but this avoids the obvious byte-position timing leak of ordinary equality.
pub fn constant_time_equal(left : Bytes, right : Bytes) -> Bool {
  let left_len = left.length()
  let right_len = right.length()
  let max_len = if left_len > right_len { left_len } else { right_len }
  let mut diff = left_len ^ right_len
  for i in 0..<max_len {
    let a = if i < left_len { left[i].to_int() } else { 0 }
    let b = if i < right_len { right[i].to_int() } else { 0 }
    diff = diff | (a ^ b)
  }
  diff == 0
}

///|
/// Return whether an HMAC secret meets a caller-selected minimum byte length.
///
/// JWT itself does not transport key-strength metadata. Applications should use
/// at least 32 unpredictable bytes for HS256 and adopt a stronger local policy
/// when their threat model requires it.
pub fn secret_has_minimum_length(secret : Bytes, minimum : Int) -> Bool {
  minimum >= 0 && secret.length() >= minimum
}
