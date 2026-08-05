///|
/// The three encoded segments of compact JWT serialization.
pub(all) struct TokenSegments {
  header : String
  claims : String
  signature : String
} derive(Debug, Eq)

///|
/// Parse compact serialization and require three segments with header/payload.
///
/// The signature segment may be empty so callers can decode the protected
/// header and return a precise `alg: none` rejection. HMAC verification still
/// rejects an empty signature.
pub fn TokenSegments::parse(token : String) -> Result[TokenSegments, JwtError] {
  let parts = token.split(".").to_array()
  if parts.length() != 3 {
    return Err(InvalidToken("token must have exactly 3 segments"))
  }
  let header = parts[0].to_owned()
  let claims = parts[1].to_owned()
  let signature = parts[2].to_owned()
  if header == "" {
    return Err(InvalidToken("header segment must not be empty"))
  }
  if claims == "" {
    return Err(InvalidToken("claims segment must not be empty"))
  }
  Ok({ header, claims, signature })
}

///|
/// Return the exact ASCII signing input covered by the HMAC.
pub fn TokenSegments::signing_input(self : TokenSegments) -> String {
  self.header + "." + self.claims
}

///|
/// Decode the signature segment.
pub fn TokenSegments::signature_bytes(
  self : TokenSegments,
) -> Result[Bytes, JwtError] {
  match base64url_decode(self.signature) {
    Some(value) => Ok(value)
    None => Err(InvalidSignature)
  }
}
