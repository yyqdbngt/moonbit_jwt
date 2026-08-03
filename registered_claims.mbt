///|
/// Typed view of the registered JWT claims defined by RFC 7519 section 4.1.
pub(all) struct RegisteredClaims {
  issuer : String?
  subject : String?
  audiences : Array[String]
  expires_at : Int?
  not_before : Int?
  issued_at : Int?
  jwt_id : String?
} derive(Debug, Eq)

///|
/// Create an empty registered-claims value.
pub fn RegisteredClaims::new() -> RegisteredClaims {
  {
    issuer: None,
    subject: None,
    audiences: [],
    expires_at: None,
    not_before: None,
    issued_at: None,
    jwt_id: None,
  }
}

///|
fn optional_string(
  object : Map[String, Json],
  name : String,
) -> Result[String?, JwtError] {
  match object.get(name) {
    None => Ok(None)
    Some(String(value)) => Ok(Some(value))
    Some(_) => Err(InvalidClaimType(name + " must be a string"))
  }
}

///|
fn optional_numeric_date(
  object : Map[String, Json],
  name : String,
) -> Result[Int?, JwtError] {
  match object.get(name) {
    None => Ok(None)
    Some(Number(value, ..)) => {
      let integer = value.to_int()
      if value == integer.to_double() {
        Ok(Some(integer))
      } else {
        Err(InvalidClaimType(name + " must be an integer NumericDate"))
      }
    }
    Some(_) => Err(InvalidClaimType(name + " must be a number"))
  }
}

///|
fn parse_audiences(
  object : Map[String, Json],
) -> Result[Array[String], JwtError] {
  match object.get(claim_aud) {
    None => Ok([])
    Some(String(value)) => Ok([value])
    Some(Array(values)) => {
      let audiences : Array[String] = []
      for value in values {
        match value {
          String(audience) => audiences.push(audience)
          _ => return Err(InvalidClaimType("aud array must contain strings"))
        }
      }
      Ok(audiences)
    }
    Some(_) => Err(InvalidClaimType("aud must be a string or string array"))
  }
}

///|
/// Parse registered claims from a JSON claims object.
///
/// Missing registered claims are allowed; present values must use the RFC type.
pub fn RegisteredClaims::from_json(
  claims : Json,
) -> Result[RegisteredClaims, JwtError] {
  let object = match claims {
    Object(value) => value
    _ => return Err(InvalidClaims("claims must be a JSON object"))
  }
  let issuer = match optional_string(object, claim_iss) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let subject = match optional_string(object, claim_sub) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let audiences = match parse_audiences(object) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let expires_at = match optional_numeric_date(object, claim_exp) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let not_before = match optional_numeric_date(object, claim_nbf) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let issued_at = match optional_numeric_date(object, claim_iat) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let jwt_id = match optional_string(object, claim_jti) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  Ok({ issuer, subject, audiences, expires_at, not_before, issued_at, jwt_id })
}

///|
/// Return whether the audience set contains `expected`.
pub fn RegisteredClaims::has_audience(
  self : RegisteredClaims,
  expected : String,
) -> Bool {
  self.audiences.any(fn(value) { value == expected })
}

///|
/// Return whether the token is expired at `now`, allowing non-negative leeway.
pub fn RegisteredClaims::is_expired_at(
  self : RegisteredClaims,
  now : Int,
  leeway : Int,
) -> Bool {
  match self.expires_at {
    Some(expiration) => now > expiration + leeway
    None => false
  }
}

///|
/// Return whether the token is not yet valid at `now`.
pub fn RegisteredClaims::is_not_yet_valid_at(
  self : RegisteredClaims,
  now : Int,
  leeway : Int,
) -> Bool {
  match self.not_before {
    Some(not_before) => now + leeway < not_before
    None => false
  }
}
