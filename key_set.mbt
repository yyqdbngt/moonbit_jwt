///|
/// A trusted HMAC verification key selected by an application-defined key id.
pub(all) struct SigningKey {
  key_id : String
  secret : Bytes
  algorithm : Algorithm?
} derive(Debug, Eq)

///|
/// Create a key that may verify any supported HMAC algorithm.
pub fn SigningKey::new(key_id : String, secret : Bytes) -> SigningKey {
  { key_id, secret, algorithm: None }
}

///|
/// Pin a key to one HMAC algorithm.
pub fn SigningKey::with_algorithm(
  self : SigningKey,
  algorithm : Algorithm,
) -> SigningKey {
  { key_id: self.key_id, secret: self.secret, algorithm: Some(algorithm) }
}

///|
/// In-memory trusted key resolver indexed by exact `kid` values.
pub(all) struct KeySet {
  mut keys : Map[String, SigningKey]
}

///|
/// Create an empty trusted key set.
pub fn KeySet::new() -> KeySet {
  { keys: Map([]) }
}

///|
/// Add or replace a trusted verification key.
pub fn KeySet::add(self : KeySet, key : SigningKey) -> KeySet {
  self.keys[key.key_id] = key
  self
}

///|
/// Remove a key identifier from the trusted set.
pub fn KeySet::remove(self : KeySet, key_id : String) -> KeySet {
  self.keys.remove(key_id)
  self
}

///|
/// Return whether a key identifier is trusted.
pub fn KeySet::contains(self : KeySet, key_id : String) -> Bool {
  self.keys.contains(key_id)
}

///|
/// Resolve a key by exact identifier without interpreting it as a path or URL.
pub fn KeySet::get(self : KeySet, key_id : String) -> SigningKey? {
  self.keys.get(key_id)
}

///|
/// Verify a JWT with the trusted key selected by its protected `kid` header.
///
/// The token-provided identifier is used only as an exact map key. It is never
/// treated as a filename, URL, database query, or other authority.
pub fn verify_with_key_set(
  token : String,
  key_set : KeySet,
) -> Result[DecodedToken, JwtError] {
  let decoded = match decode(token) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let key_id = match decoded.key_id() {
    Some(value) if value != "" => value
    _ => return Err(InvalidHeader("kid is required for key-set verification"))
  }
  let key = match key_set.get(key_id) {
    Some(value) => value
    None => return Err(InvalidSignature)
  }
  let declared = match decoded.algorithm() {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  match key.algorithm {
    Some(expected) if expected != declared =>
      return Err(
        InvalidAlgorithm("key " + key_id + " is pinned to " + expected.to_str()),
      )
    _ => ()
  }
  match verify_with_alg(token, key.secret) {
    Ok(_) => Ok(decoded)
    Err(error) => Err(error)
  }
}

///|
/// Resolve a trusted key, verify the signature, and enforce claim policy.
pub fn validate_with_key_set(
  token : String,
  key_set : KeySet,
  options : ValidationOptions,
) -> Result[Json, JwtError] {
  if token.length() > options.max_token_length {
    return Err(InvalidToken("token exceeds configured length limit"))
  }
  let decoded = match verify_with_key_set(token, key_set) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let algorithm = match decoded.algorithm() {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  validate_verified_claims(decoded.claims, algorithm, options)
}
