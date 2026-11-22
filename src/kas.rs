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

/// The KAS endpoint, its OAuth bearer token, and an optional trusted archive origin.
pub struct KasConfig {
    endpoint: String,
    manifest_origin: Option<String>,
    token: Zeroizing<String>,
    agent: Agent,
}

impl KasConfig {
    /// Uses HTTPS, with HTTP available for loopback development endpoints.
    pub fn new(endpoint: &str, access_token: impl Into<String>) -> Result<Self, Error> {
        let endpoint = validated_origin(endpoint)?;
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
            endpoint: endpoint.to_owned(),
            manifest_origin: None,
            token,
            agent,
        })
    }

    /// Configures the single trusted KAS origin used in the archive.
    ///
    /// New archives record this origin. Readers require an exact match. Requests
    /// and bearer tokens still go to the endpoint passed to [Self::new].
    pub fn with_manifest_origin(mut self, origin: &str) -> Result<Self, Error> {
        self.manifest_origin = Some(validated_origin(origin)?.to_owned());
        Ok(self)
    }

    pub(crate) fn manifest_origin(&self) -> &str {
        self.manifest_origin.as_deref().unwrap_or(&self.endpoint)
    }

    fn request<T: DeserializeOwned>(&self, method: &str, body: impl Serialize) -> Result<T, Error> {
        let mut response = self
            .agent
            .post(format!("{}/kas.AccessService/{method}", self.endpoint))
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

fn validated_origin(origin: &str) -> Result<&str, Error> {
    let invalid = || Error::Configuration("expected an HTTPS origin or loopback HTTP origin");
    if !origin.is_ascii()
        || origin
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        || origin.contains(['?', '#', '@', '\\'])
    {
        return Err(invalid());
    }
    let uri: Uri = origin.parse().map_err(|_| invalid())?;
    let host = uri
        .host()
        .filter(|host| !host.is_empty())
        .ok_or_else(invalid)?;
    let port = uri
        .authority()
        .and_then(|authority| authority.as_str().strip_prefix(host))
        .ok_or_else(invalid)?;
    let valid_port = port.is_empty()
        || port.strip_prefix(':').is_some_and(|port| {
            !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok()
        });
    let loopback = host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "[::1]");
    if uri.path() != "/"
        || !valid_port
        || !(uri.scheme_str() == Some("https") || (uri.scheme_str() == Some("http") && loopback))
    {
        return Err(invalid());
    }
    Ok(origin.strip_suffix('/').unwrap_or(origin))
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

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "http://127.0.0.1:3000";
    const TOKEN: &str = "fixture-secret";

    #[test]
    fn manifest_origin_can_differ_from_the_transport_endpoint() {
        let kas = KasConfig::new(&format!("{ENDPOINT}/"), TOKEN).unwrap();
        assert_eq!(kas.manifest_origin(), ENDPOINT);
        let kas = kas
            .with_manifest_origin("https://archive.example:443/")
            .unwrap();
        assert_eq!(kas.manifest_origin(), "https://archive.example:443");
        assert_eq!(kas.endpoint, ENDPOINT);
        for origin in ["http://LOCALHOST:3000", "http://[::1]:3000"] {
            assert_eq!(
                KasConfig::new(origin, TOKEN).unwrap().manifest_origin(),
                origin
            );
        }
    }

    #[test]
    fn rejects_invalid_endpoint_and_archive_origins_without_echoing_credentials() {
        for origin in [
            "https://archive.example/path",
            "https://archive.example//",
            "https://archive.example?",
            "https://archive.example#",
            "https://user:fixture-secret@archive.example",
            "https://archive.example:",
            "https://archive.example:65536",
            "https://archive.example\n",
            "https://archive.example\\",
            "http://archive.example",
        ] {
            for result in [
                KasConfig::new(origin, TOKEN),
                KasConfig::new(ENDPOINT, TOKEN)
                    .unwrap()
                    .with_manifest_origin(origin),
            ] {
                let error = match result {
                    Err(error @ Error::Configuration(_)) => error,
                    _ => panic!("invalid origin accepted"),
                };
                assert!(!format!("{error} {error:?}").contains(TOKEN));
            }
        }
    }
}
