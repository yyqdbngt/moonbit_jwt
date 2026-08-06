///|
/// Validate the protected JOSE header features understood by this library.
///
/// Only HS256, HS384, and HS512 are accepted. Critical extensions are rejected
/// because processing an unknown critical parameter as if it were understood is
/// unsafe. RFC 7797 unencoded payloads (`b64: false`) are not supported.
fn validate_protected_header(header : Json) -> Result[Algorithm, JwtError] {
  let object = match header {
    Object(value) => value
    _ => return Err(InvalidHeader("header must be a JSON object"))
  }
  match object.get("crit") {
    None => ()
    Some(Array(values)) if values.is_empty() => ()
    Some(_) =>
      return Err(InvalidHeader("critical JOSE extensions are not supported"))
  }
  match object.get("b64") {
    Some(False) =>
      return Err(InvalidHeader("unencoded JWT payloads are not supported"))
    Some(True) | None => ()
    Some(_) => return Err(InvalidHeader("b64 header must be boolean"))
  }
  match object.get("alg") {
    Some(String("HS256")) => Ok(HS256)
    Some(String("HS384")) => Ok(HS384)
    Some(String("HS512")) => Ok(HS512)
    Some(String(value)) => Err(InvalidAlgorithm(value))
    Some(_) => Err(InvalidHeader("alg field must be a string"))
    None => Err(InvalidHeader("alg field is required"))
  }
}
