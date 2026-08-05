///|
/// High-level builder that keeps the protected header and claims together.
pub(all) struct TokenBuilder {
  header : JwtHeader
  claims : ClaimsBuilder
}

///|
/// Create a token builder for a supported HMAC algorithm.
pub fn TokenBuilder::new(algorithm : Algorithm) -> TokenBuilder {
  { header: JwtHeader::new(algorithm), claims: ClaimsBuilder::new() }
}

///|
/// Set the protected key identifier.
pub fn TokenBuilder::key_id(
  self : TokenBuilder,
  key_id : String,
) -> TokenBuilder {
  { header: self.header.with_key_id(key_id), claims: self.claims }
}

///|
/// Set the issuer claim.
pub fn TokenBuilder::issuer(
  self : TokenBuilder,
  issuer : String,
) -> TokenBuilder {
  ignore(self.claims.issuer(issuer))
  self
}

///|
/// Set the subject claim.
pub fn TokenBuilder::subject(
  self : TokenBuilder,
  subject : String,
) -> TokenBuilder {
  ignore(self.claims.subject(subject))
  self
}

///|
/// Set a single audience claim.
pub fn TokenBuilder::audience(
  self : TokenBuilder,
  audience : String,
) -> TokenBuilder {
  ignore(self.claims.audience(audience))
  self
}

///|
/// Set several audience values.
pub fn TokenBuilder::audiences(
  self : TokenBuilder,
  audiences : Array[String],
) -> TokenBuilder {
  ignore(self.claims.audiences(audiences))
  self
}

///|
/// Set the expiration NumericDate.
pub fn TokenBuilder::expires_at(
  self : TokenBuilder,
  expiration : Int,
) -> TokenBuilder {
  ignore(self.claims.expires_at(expiration))
  self
}

///|
/// Set the not-before NumericDate.
pub fn TokenBuilder::not_before(
  self : TokenBuilder,
  not_before : Int,
) -> TokenBuilder {
  ignore(self.claims.not_before(not_before))
  self
}

///|
/// Set the issued-at NumericDate.
pub fn TokenBuilder::issued_at(
  self : TokenBuilder,
  issued_at : Int,
) -> TokenBuilder {
  ignore(self.claims.issued_at(issued_at))
  self
}

///|
/// Set the unique JWT identifier.
pub fn TokenBuilder::jwt_id(
  self : TokenBuilder,
  jwt_id : String,
) -> TokenBuilder {
  ignore(self.claims.jwt_id(jwt_id))
  self
}

///|
/// Set an arbitrary custom JSON claim.
pub fn TokenBuilder::claim(
  self : TokenBuilder,
  name : String,
  value : Json,
) -> TokenBuilder {
  ignore(self.claims.set(name, value))
  self
}

///|
/// Produce the compact JWT with the algorithm declared by this builder.
pub fn TokenBuilder::sign(self : TokenBuilder, secret : Bytes) -> String {
  sign_claims(self.header, self.claims, secret)
}

///|
/// Return the protected header before signing.
pub fn TokenBuilder::header(self : TokenBuilder) -> JwtHeader {
  self.header
}

///|
/// Return the claims JSON before signing.
pub fn TokenBuilder::claims_json(self : TokenBuilder) -> Json {
  self.claims.to_json()
}
