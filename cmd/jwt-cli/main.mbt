///|
fn usage() -> String {
  (
    #|moonbit_jwt CLI
    #|
    #|Usage:
    #|  moon run cmd/jwt-cli -- sign <HS256|HS384|HS512> '<claims-json>' <secret>
    #|  moon run cmd/jwt-cli -- verify <token> <secret>
    #|  moon run cmd/jwt-cli -- decode <token>
    #|
    #|Security:
    #|  Command-line secrets may be visible to other local processes. The CLI is a
    #|  development and interoperability tool, not a production secret interface.
  )
}

///|
fn arg_at(args : Array[String], index : Int) -> String? {
  if index < 0 || index >= args.length() {
    None
  } else {
    Some(args[index])
  }
}

///|
fn print_error(error : @jwt.JwtError) -> Unit {
  let object : Map[String, Json] = Map([])
  object["ok"] = Json::boolean(false)
  object["error"] = Json::string(error.message())
  println(Json::object(object).stringify())
}

///|
fn sign_command(
  algorithm : String,
  claims_text : String,
  secret : String,
) -> Unit {
  let algorithm = match @jwt.Algorithm::from_str(algorithm) {
    Ok(value) => value
    Err(error) => {
      print_error(error)
      return
    }
  }
  let claims = @json.parse(claims_text) catch {
    _ => {
      print_error(@jwt.InvalidClaims("claims argument is not valid JSON"))
      return
    }
  }
  match
    @jwt.sign_json(@jwt.JwtHeader::new(algorithm), claims, @utf8.encode(secret)) {
    Ok(token) => println(token)
    Err(error) => print_error(error)
  }
}

///|
fn verify_command(token : String, secret : String) -> Unit {
  match @jwt.verify_with_alg(token, @utf8.encode(secret)) {
    Ok(algorithm) => {
      let object : Map[String, Json] = Map([])
      object["ok"] = Json::boolean(true)
      object["algorithm"] = Json::string(algorithm.to_str())
      println(Json::object(object).stringify())
    }
    Err(error) => print_error(error)
  }
}

///|
fn decode_command(token : String) -> Unit {
  match @jwt.decode(token) {
    Ok(decoded) => {
      let object : Map[String, Json] = Map([])
      object["header"] = decoded.header
      object["claims"] = decoded.claims
      object["signature"] = Json::string(decoded.raw_signature)
      println(Json::object(object).stringify())
    }
    Err(error) => print_error(error)
  }
}

///|
fn main {
  let args = @env.args()
  match (arg_at(args, 1), arg_at(args, 2), arg_at(args, 3), arg_at(args, 4)) {
    (Some("sign"), Some(algorithm), Some(claims), Some(secret)) =>
      sign_command(algorithm, claims, secret)
    (Some("verify"), Some(token), Some(secret), None) =>
      verify_command(token, secret)
    (Some("decode"), Some(token), None, None) => decode_command(token)
    (Some("help"), _, _, _) | (Some("--help"), _, _, _) | (None, _, _, _) =>
      println(usage())
    _ => println(usage())
  }
}
