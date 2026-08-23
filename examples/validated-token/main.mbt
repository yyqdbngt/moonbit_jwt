///|
fn main {
  // This deterministic key and timestamp are documentation fixtures only.
  // Production applications must load random secret bytes from protected state.
  let secret = @utf8.encode("example-only-secret-with-32-bytes")
  let now = 1787529600
  let token = @jwt.TokenBuilder::new(HS256)
    |> @jwt.TokenBuilder::key_id("example-2026-08")
    |> @jwt.TokenBuilder::issuer("https://issuer.example")
    |> @jwt.TokenBuilder::subject("user-123")
    |> @jwt.TokenBuilder::audience("example-api")
    |> @jwt.TokenBuilder::issued_at(now)
    |> @jwt.TokenBuilder::expires_at(now + 900)
    |> @jwt.TokenBuilder::sign(secret)
  let policy = @jwt.ValidationOptions::new(now + 30)
    |> @jwt.ValidationOptions::with_algorithm(HS256)
    |> @jwt.ValidationOptions::with_issuer("https://issuer.example")
    |> @jwt.ValidationOptions::with_audience("example-api")
    |> @jwt.ValidationOptions::with_subject("user-123")
    |> @jwt.ValidationOptions::require_expiration()
    |> @jwt.ValidationOptions::require_issued_at()
    |> @jwt.ValidationOptions::with_max_age(900)
    |> @jwt.ValidationOptions::with_minimum_secret_length(32)
  match @jwt.validate(token, secret, policy) {
    Ok(_) => {
      println("issued compact JWT:")
      println(token)
      println("validation: accepted")
    }
    Err(error) => {
      println("validation: rejected")
      println(error.message())
    }
  }
}
