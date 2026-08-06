///|
/// Validation options for JWT verification.
pub(all) struct ValidationOptions {
  /// Expected issuer; if set, the token's iss claim must match.
  mut expected_issuer : String?
  /// Expected audience; if set, the token's aud claim must contain it.
  mut expected_audience : String?
  /// Expected subject; if set, the token's sub claim must match.
  mut expected_subject : String?
  /// Expected signing algorithm; if set, the token's header alg must match.
  mut expected_algorithm : Algorithm?
  /// Require the `exp` claim to be present.
  mut require_expiration : Bool
  /// Require the `iat` claim to be present.
  mut require_issued_at : Bool
  /// Maximum token age in seconds, measured from `iat`.
  mut max_age : Int?
  /// Maximum compact token length accepted before decoding.
  mut max_token_length : Int
  /// Minimum HMAC secret length required by this validation call.
  mut minimum_secret_length : Int
  /// Current time in seconds since epoch (for exp/nbf checks).
  /// Current time in seconds since epoch.
  mut now_time : Int
  /// Leeway in seconds for time-based checks (clock skew tolerance).
  mut leeway : Int
}

///|
/// Default validation options: no issuer/audience check, leeway=0.
pub fn ValidationOptions::new(now : Int) -> ValidationOptions {
  {
    expected_issuer: None,
    expected_audience: None,
    expected_subject: None,
    expected_algorithm: None,
    require_expiration: false,
    require_issued_at: false,
    max_age: None,
    max_token_length: 1048576,
    minimum_secret_length: 0,
    now_time: now,
    leeway: 0,
  }
}

///|
/// Set expected issuer.
pub fn ValidationOptions::with_issuer(
  self : ValidationOptions,
  iss : String,
) -> ValidationOptions {
  self.expected_issuer = Some(iss)
  self
}

///|
/// Set expected audience.
pub fn ValidationOptions::with_audience(
  self : ValidationOptions,
  aud : String,
) -> ValidationOptions {
  self.expected_audience = Some(aud)
  self
}

///|
/// Set the expected subject.
pub fn ValidationOptions::with_subject(
  self : ValidationOptions,
  subject : String,
) -> ValidationOptions {
  self.expected_subject = Some(subject)
  self
}

///|
/// Set clock skew leeway in seconds.
pub fn ValidationOptions::with_leeway(
  self : ValidationOptions,
  seconds : Int,
) -> ValidationOptions {
  self.leeway = if seconds < 0 { 0 } else { seconds }
  self
}

///|
/// Require every accepted token to contain an expiration claim.
pub fn ValidationOptions::require_expiration(
  self : ValidationOptions,
) -> ValidationOptions {
  self.require_expiration = true
  self
}

///|
/// Require every accepted token to contain an issued-at claim.
pub fn ValidationOptions::require_issued_at(
  self : ValidationOptions,
) -> ValidationOptions {
  self.require_issued_at = true
  self
}

///|
/// Reject tokens older than `seconds` according to their required `iat` claim.
pub fn ValidationOptions::with_max_age(
  self : ValidationOptions,
  seconds : Int,
) -> ValidationOptions {
  self.max_age = Some(if seconds < 0 { 0 } else { seconds })
  self.require_issued_at = true
  self
}

///|
/// Set the maximum accepted compact token length.
pub fn ValidationOptions::with_token_length_limit(
  self : ValidationOptions,
  maximum : Int,
) -> ValidationOptions {
  self.max_token_length = if maximum < 1 { 1 } else { maximum }
  self
}

///|
/// Require an HMAC secret with at least `minimum` bytes.
pub fn ValidationOptions::with_minimum_secret_length(
  self : ValidationOptions,
  minimum : Int,
) -> ValidationOptions {
  self.minimum_secret_length = if minimum < 0 { 0 } else { minimum }
  self
}

///|
/// Pin the expected signing algorithm.
///
/// When set, tokens whose header `alg` does not match are rejected. This guards
/// against algorithm-confusion and downgrade attacks (including `alg: none`),
/// since signature verification only ever accepts HMAC algorithms.
pub fn ValidationOptions::with_algorithm(
  self : ValidationOptions,
  alg : Algorithm,
) -> ValidationOptions {
  self.expected_algorithm = Some(alg)
  self
}

///|
/// Apply claim policy after a signature has been verified by a trusted key.
fn validate_verified_claims(
  claims : Json,
  alg : Algorithm,
  options : ValidationOptions,
) -> Result[Json, JwtError] {
  // Step 1b: enforce a pinned algorithm if one was configured.
  match options.expected_algorithm {
    Some(expected) =>
      if alg != expected {
        return Err(
          InvalidAlgorithm(
            "algorithm mismatch: expected " +
            expected.to_str() +
            ", token uses " +
            alg.to_str(),
          ),
        )
      }
    None => ()
  }
  let registered = match RegisteredClaims::from_json(claims) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // Step 3: check expiration (exp)
  match registered.expires_at {
    Some(exp) => {
      if options.now_time > exp + options.leeway {
        return Err(TokenExpired)
      }
      ()
    }
    None =>
      if options.require_expiration {
        return Err(MissingClaim(claim_exp))
      }
  }
  // Step 4: check not-before (nbf)
  match registered.not_before {
    Some(nbf) => {
      if options.now_time + options.leeway < nbf {
        return Err(InvalidClaims("token not yet valid (nbf)"))
      }
      ()
    }
    None => ()
  }
  // Step 4b: reject future issuance and enforce maximum age.
  match registered.issued_at {
    Some(issued_at) => {
      if issued_at > options.now_time + options.leeway {
        return Err(TokenIssuedInFuture)
      }
      match options.max_age {
        Some(max_age) =>
          if options.now_time > issued_at + max_age + options.leeway {
            return Err(InvalidClaims("token exceeds maximum age"))
          }
        None => ()
      }
    }
    None => if options.require_issued_at { return Err(MissingClaim(claim_iat)) }
  }
  // Step 5: check issuer (iss)
  match options.expected_issuer {
    Some(expected) =>
      match registered.issuer {
        Some(actual) =>
          if actual != expected {
            return Err(
              InvalidClaims(
                "issuer mismatch: expected " + expected + ", got " + actual,
              ),
            )
          }
        None => return Err(InvalidClaims("expected issuer but token has none"))
      }
    None => ()
  }
  // Step 6: check audience (aud)
  match options.expected_audience {
    Some(expected) =>
      if registered.audiences.is_empty() {
        return Err(InvalidClaims("expected audience but token has none"))
      } else if !registered.has_audience(expected) {
        return Err(InvalidClaims("audience mismatch"))
      }
    None => ()
  }
  // Step 7: check subject (sub)
  match options.expected_subject {
    Some(expected) =>
      match registered.subject {
        Some(actual) =>
          if actual != expected {
            return Err(InvalidClaims("subject mismatch"))
          }
        None => return Err(InvalidClaims("expected subject but token has none"))
      }
    None => ()
  }
  Ok(claims)
}

///|
/// Validate a token's signature and claims according to [ValidationOptions].
pub fn validate(
  token : String,
  secret : Bytes,
  options : ValidationOptions,
) -> Result[Json, JwtError] {
  if token.length() > options.max_token_length {
    return Err(InvalidToken("token exceeds configured length limit"))
  }
  if !secret_has_minimum_length(secret, options.minimum_secret_length) {
    return Err(InvalidSignature)
  }
  let algorithm = match verify_with_alg(token, secret) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let claims = match decode_claims(token) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  validate_verified_claims(claims, algorithm, options)
}

///|
/// Convenience: validate with only signature + expiration check.
pub fn validate_with_expiry(
  token : String,
  secret : Bytes,
  now : Int,
) -> Result[Json, JwtError] {
  let opts = ValidationOptions::new(now)
  validate(token, secret, opts)
}

///|
/// Check if a token is expired without verifying signature.
pub fn is_expired(token : String, now : Int, leeway : Int) -> Bool {
  match decode_claims(token) {
    Err(_) => true
    Ok(claims) =>
      match RegisteredClaims::from_json(claims) {
        Ok(registered) => registered.is_expired_at(now, leeway)
        Err(_) => true
      }
  }
}
