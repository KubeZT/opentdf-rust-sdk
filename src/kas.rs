use crate::Error;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use openssl::{
    encrypt::{Decrypter, Encrypter},
    hash::MessageDigest,
    pkey::{PKey, Public},
    rsa::{Padding, Rsa},
    sign::Signer,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use ureq::{Agent, http::Uri};
use zeroize::Zeroizing;

/// The trusted KAS origin and an OAuth bearer token issued for that service.
pub struct KasConfig {
    origin: String,
    token: Zeroizing<String>,
    agent: Agent,
}

impl KasConfig {
    /// Uses HTTPS, with HTTP available for loopback development endpoints.
    pub fn new(origin: &str, access_token: impl Into<String>) -> Result<Self, Error> {
        let origin = origin.trim_end_matches('/');
        let uri: Uri = origin
            .parse()
            .map_err(|_| Error::Configuration("invalid KAS origin"))?;
        let host = uri.host().ok_or(Error::Configuration("missing KAS host"))?;
        let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
        if origin.contains('#')
            || uri
                .authority()
                .is_some_and(|authority| authority.as_str().contains('@'))
            || uri.path() != "/"
            || uri.query().is_some()
            || !(uri.scheme_str() == Some("https")
                || (uri.scheme_str() == Some("http") && loopback))
        {
            return Err(Error::Configuration(
                "expected an HTTPS origin or loopback HTTP origin",
            ));
        }
        let token = Zeroizing::new(access_token.into());
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
        {
            return Err(Error::Configuration("invalid bearer token"));
        }
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(15)))
            .build()
            .into();
        Ok(Self {
            origin: origin.to_owned(),
            token,
            agent,
        })
    }

    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    fn request<T: DeserializeOwned>(&self, method: &str, body: impl Serialize) -> Result<T, Error> {
        let mut response = self
            .agent
            .post(format!("{}/kas.AccessService/{method}", self.origin))
            .header("Connect-Protocol-Version", "1")
            .header("Authorization", format!("Bearer {}", self.token.as_str()))
            .send_json(body)
            .map_err(|_| Error::Kas("transport error"))?;
        match response.status().as_u16() {
            200 => (),
            401 => return Err(Error::Authentication),
            403 => {
                #[derive(serde::Deserialize)]
                struct ConnectError {
                    code: String,
                }
                let error = response
                    .body_mut()
                    .with_config()
                    .limit(4096)
                    .read_json::<ConnectError>();
                return match error {
                    Ok(error) if error.code == "permission_denied" => Err(Error::PermissionDenied),
                    _ => Err(Error::Kas("unexpected HTTP 403")),
                };
            }
            _ => return Err(Error::Kas("unexpected HTTP status")),
        }
        response
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_json()
            .map_err(|_| Error::Kas("invalid response"))
    }

    pub(crate) fn public_key(&self) -> Result<(String, PKey<Public>), Error> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct PublicKeyResponse {
            kid: String,
            public_key: String,
        }

        let response: PublicKeyResponse =
            self.request("PublicKey", json!({"algorithm": "rsa:2048"}))?;
        let key = PKey::public_key_from_pem(response.public_key.as_bytes())?;
        if response.kid.is_empty() || key.rsa()?.size() != 256 {
            return Err(Error::Kas("expected an RSA-2048 KAS key and key ID"));
        }
        Ok((response.kid, key))
    }

    pub(crate) fn rewrap(
        &self,
        policy: &str,
        key_access: &impl Serialize,
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RewrapResponse {
            entity_wrapped_key: String,
        }

        let session = PKey::from_rsa(Rsa::generate(2048)?)?;
        let pem = String::from_utf8(session.public_key_to_pem()?).map_err(|_| Error::Crypto)?;
        let request_body = json!({
            "policy": policy,
            "clientPublicKey": pem,
            "keyAccess": key_access,
        });
        let iat = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Kas("invalid system clock"))?
            .as_secs();
        let claims = json!({"requestBody": request_body.to_string(), "iat": iat, "exp": iat + 60});
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        let mut signer = Signer::new(MessageDigest::sha256(), &session)?;
        signer.set_rsa_padding(Padding::PKCS1)?;
        signer.update(signing_input.as_bytes())?;
        let signature = URL_SAFE_NO_PAD.encode(signer.sign_to_vec()?);
        let response: RewrapResponse = self.request(
            "Rewrap",
            json!({"signedRequestToken": format!("{signing_input}.{signature}")}),
        )?;
        let wrapped = STANDARD
            .decode(response.entity_wrapped_key)
            .map_err(|_| Error::Kas("invalid wrapped session key"))?;
        if wrapped.len() != 256 {
            return Err(Error::Kas("invalid wrapped session key size"));
        }
        let mut decrypt = Decrypter::new(&session)?;
        decrypt.set_rsa_padding(Padding::PKCS1_OAEP)?;
        decrypt.set_rsa_oaep_md(MessageDigest::sha1())?;
        decrypt.set_rsa_mgf1_md(MessageDigest::sha1())?;
        let mut decoded = Zeroizing::new(vec![0; decrypt.decrypt_len(&wrapped)?]);
        if decrypt.decrypt(&wrapped, decoded.as_mut_slice())? != 32 {
            return Err(Error::Kas("invalid data key size"));
        }
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&decoded[..32]);
        Ok(key)
    }
}

pub(crate) fn wrap_key(key: &PKey<Public>, dek: &[u8; 32]) -> Result<String, Error> {
    // This RSA-OAEP parameter set is part of the Java/KAS wire profile.
    let mut encrypt = Encrypter::new(key)?;
    encrypt.set_rsa_padding(Padding::PKCS1_OAEP)?;
    encrypt.set_rsa_oaep_md(MessageDigest::sha1())?;
    encrypt.set_rsa_mgf1_md(MessageDigest::sha1())?;
    let mut wrapped = vec![0; encrypt.encrypt_len(dek)?];
    let len = encrypt.encrypt(dek, &mut wrapped)?;
    Ok(STANDARD.encode(&wrapped[..len]))
}
