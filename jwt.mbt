///|
/// JWT signing algorithm.
pub(all) enum Algorithm {
  HS256
  HS384
  HS512
} derive(Debug, Eq)

///|
/// Convert algorithm to its JOSE name string.
pub fn Algorithm::to_str(self : Algorithm) -> String {
  match self {
    HS256 => "HS256"
    HS384 => "HS384"
    HS512 => "HS512"
  }
}

///|
/// Parse one of the supported JOSE HMAC algorithm names.
pub fn Algorithm::from_str(value : String) -> Result[Algorithm, JwtError] {
  match value {
    "HS256" => Ok(HS256)
    "HS384" => Ok(HS384)
    "HS512" => Ok(HS512)
    other => Err(InvalidAlgorithm(other))
  }
}

///|
/// JWT error type.
pub(all) enum JwtError {
  InvalidToken(String)
  InvalidSignature
  InvalidAlgorithm(String)
  InvalidHeader(String)
  InvalidClaims(String)
  TokenExpired
  TokenNotYetValid
  TokenIssuedInFuture
  MissingClaim(String)
  InvalidClaimType(String)
} derive(Debug, Eq)

///|
/// Return a stable human-readable description of a JWT error.
pub fn JwtError::message(self : JwtError) -> String {
  match self {
    InvalidToken(detail) => "invalid token: " + detail
    InvalidSignature => "invalid signature"
    InvalidAlgorithm(detail) => "invalid algorithm: " + detail
    InvalidHeader(detail) => "invalid header: " + detail
    InvalidClaims(detail) => "invalid claims: " + detail
    TokenExpired => "token expired"
    TokenNotYetValid => "token is not yet valid"
    TokenIssuedInFuture => "token was issued in the future"
    MissingClaim(name) => "missing required claim: " + name
    InvalidClaimType(name) => "invalid claim type: " + name
  }
}

///|
/// JWT header structure.
pub(all) struct JwtHeader {
  mut alg : Algorithm
  mut typ : String
  mut kid : String?
} derive(Debug, Eq)

///|
/// Create a JWT header for a supported HMAC algorithm.
pub fn JwtHeader::new(algorithm : Algorithm) -> JwtHeader {
  { alg: algorithm, typ: "JWT", kid: None }
}

///|
/// Default header for HS256.
pub fn JwtHeader::hs256() -> JwtHeader {
  JwtHeader::new(HS256)
}

///|
/// Attach a key identifier used by a trusted key resolver.
pub fn JwtHeader::with_key_id(self : JwtHeader, key_id : String) -> JwtHeader {
  self.kid = Some(key_id)
  self
}

///|
/// Override the JOSE type header. JWT producers normally keep the default.
pub fn JwtHeader::with_type(self : JwtHeader, token_type : String) -> JwtHeader {
  self.typ = token_type
  self
}

///|
/// Return the signing algorithm declared by this header.
pub fn JwtHeader::algorithm(self : JwtHeader) -> Algorithm {
  self.alg
}

///|
/// Return the optional key identifier declared by this header.
pub fn JwtHeader::key_id(self : JwtHeader) -> String? {
  self.kid
}

///|
/// Return the JOSE type value declared by this header.
pub fn JwtHeader::token_type(self : JwtHeader) -> String {
  self.typ
}

///|
/// Encode header to JSON.
fn JwtHeader::to_json(self : JwtHeader) -> Json {
  let obj : Map[String, Json] = Map([])
  obj["alg"] = Json::string(self.alg.to_str())
  obj["typ"] = Json::string(self.typ)
  match self.kid {
    Some(k) => obj["kid"] = Json::string(k)
    None => ()
  }
  Json::object(obj)
}

///|
/// Sign a typed JSON claims object using the algorithm declared by `header`.
///
/// This is the preferred signing entry point because the protected `alg` value
/// and the selected HMAC implementation cannot diverge.
pub fn sign_json(
  header : JwtHeader,
  claims : Json,
  secret : Bytes,
) -> Result[String, JwtError] {
  match claims {
    Object(_) =>
      Ok(
        sign(
          header.alg,
          header.to_json().stringify(),
          claims.stringify(),
          secret,
        ),
      )
    _ => Err(InvalidClaims("claims must be a JSON object"))
  }
}

///|
/// Sign claims produced by [ClaimsBuilder] using a typed header.
pub fn sign_claims(
  header : JwtHeader,
  claims : ClaimsBuilder,
  secret : Bytes,
) -> String {
  sign(
    header.alg,
    header.to_json().stringify(),
    claims.to_json_string(),
    secret,
  )
}

///|
/// Sign a JWT token with HS256 (or HS384/HS512).
///
/// `header_json` and `claims_json` should be pre-built JSON strings.
pub fn sign(
  alg : Algorithm,
  header_json : String,
  claims_json : String,
  secret : Bytes,
) -> String {
  let header_b64 = base64url_encode_str(header_json)
  let claims_b64 = base64url_encode_str(claims_json)
  let signing_input = header_b64 + "." + claims_b64
  let signing_bytes = @utf8.encode(signing_input)
  let mac = match alg {
    HS256 => hmac_sha256(secret, signing_bytes)
    HS384 => hmac_sha384(secret, signing_bytes)
    HS512 => hmac_sha512(secret, signing_bytes)
  }
  let sig_b64 = base64url_encode(mac)
  signing_input + "." + sig_b64
}

///|
/// Convenience: sign HS256 with a string secret and pre-made header + claims JSON.
pub fn sign_hs256(
  header : JwtHeader,
  claims_json : String,
  secret : Bytes,
) -> String {
  let header_json = header.to_json().stringify()
  sign(HS256, header_json, claims_json, secret)
}

///|
/// Verify a JWT token's signature. Returns Ok(()) if valid, Err otherwise.
pub fn verify(token : String, secret : Bytes) -> Result[Unit, JwtError] {
  match verify_with_alg(token, secret) {
    Ok(_) => Ok(())
    Err(error) => Err(error)
  }
}

///|
/// Decode the claims payload from a JWT token (without verifying signature).
pub fn decode_claims(token : String) -> Result[Json, JwtError] {
  let segments = match TokenSegments::parse(token) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  match base64url_decode(segments.claims) {
    Some(claims_bytes) =>
      try {
        let j = @json.parse(@utf8.decode_lossy(claims_bytes))
        Ok(j)
      } catch {
        _ => Err(InvalidClaims("claims is not valid JSON"))
      }
    None => Err(InvalidClaims("cannot decode claims base64url"))
  }
}
