use crate::Error;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use openssl::{
    encrypt::{Decrypter, Encrypter},
    hash::MessageDigest,
    pkey::{PKey, Private, Public},
    rsa::{Padding, Rsa},
    sign::Signer,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use ureq::{
    Agent, Body,
    http::{Response, Uri},
};
use zeroize::Zeroizing;

mod auth;
mod ec;

#[cfg(test)]
mod test_server;
#[cfg(test)]
mod transport_tests;

use auth::{Authorization, discover_platform};

const MAX_RESPONSE: u64 = 128 * 1024;

/// Algorithm for KAS key wrapping and the rewrap session key.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum KasAlgorithm {
    /// RSA-2048 OAEP, the default.
    #[default]
    Rsa2048,
    /// Ephemeral P-256 ECDH with the OpenTDF HKDF and AES-GCM wire format.
    P256,
}

/// The trusted KAS endpoint, its authentication, and an optional archive origin.
pub struct KasConfig {
    endpoint: String,
    manifest_origin: Option<String>,
    authorization: Option<Authorization>,
    key_algorithm: KasAlgorithm,
    key_id: Option<String>,
    wrapping_key: Option<(String, String)>,
    agent: Agent,
}

impl KasConfig {
    /// Uses HTTPS, with HTTP available for loopback development endpoints.
    pub fn new(endpoint: &str, access_token: impl Into<String>) -> Result<Self, Error> {
        Self::configured(
            endpoint,
            Some(Authorization::bearer(access_token.into())?),
            http_agent(),
        )
    }

    /// Encrypts with a supplied per-bundle P-256 public key without contacting KAS.
    pub fn from_public_key(origin: &str, key_id: &str, public_key: &str) -> Result<Self, Error> {
        if key_id.is_empty() {
            return Err(Error::Configuration("KAS key ID must not be empty"));
        }
        ec::public_key(public_key)?;
        let mut config = Self::configured(origin, None, http_agent())?;
        config.key_algorithm = KasAlgorithm::P256;
        config.wrapping_key = Some((key_id.to_owned(), public_key.to_owned()));
        Ok(config)
    }

    /// Uses an explicit KAS endpoint and fetches a token from the configured OIDC issuer on demand.
    pub fn from_client_credentials(
        endpoint: &str,
        issuer: &str,
        client_id: &str,
        client_secret: &str,
    ) -> Result<Self, Error> {
        Self::configured(
            endpoint,
            Some(Authorization::client_credentials(
                issuer,
                client_id,
                client_secret,
            )?),
            http_agent(),
        )
    }

    /// Discovers the KAS from a trusted platform, using its own origin if it advertises no base key.
    pub fn discover(platform: &str, access_token: impl Into<String>) -> Result<Self, Error> {
        let authorization = Authorization::bearer(access_token.into())?;
        let agent = http_agent();
        let endpoint = discover_platform(&agent, platform, None)?;
        Self::configured(&endpoint, Some(authorization), agent)
    }

    /// Discovers the KAS from a trusted platform and checks its issuer against the configured issuer.
    ///
    /// A token is fetched when the SDK first needs to make a KAS request.
    pub fn discover_with_client_credentials(
        platform: &str,
        issuer: &str,
        client_id: &str,
        client_secret: &str,
    ) -> Result<Self, Error> {
        let authorization = Authorization::client_credentials(issuer, client_id, client_secret)?;
        let agent = http_agent();
        let endpoint = discover_platform(&agent, platform, Some(issuer))?;
        Self::configured(&endpoint, Some(authorization), agent)
    }

    fn configured(
        endpoint: &str,
        authorization: Option<Authorization>,
        agent: Agent,
    ) -> Result<Self, Error> {
        Ok(Self {
            endpoint: validated_origin(endpoint)?.to_owned(),
            manifest_origin: None,
            authorization,
            key_algorithm: KasAlgorithm::default(),
            key_id: None,
            wrapping_key: None,
            agent,
        })
    }

    /// Selects the algorithm for new TDFs and rewrap sessions.
    ///
    /// When opening a TDF, the archived key and the rewrap session can use different algorithms.
    #[must_use]
    pub fn with_key_algorithm(mut self, algorithm: KasAlgorithm) -> Self {
        self.key_algorithm = algorithm;
        self
    }

    /// Selects a KAS wrapping key for new TDFs. The KAS must return the same key ID.
    pub fn with_key_id(mut self, key_id: &str) -> Result<Self, Error> {
        if key_id.is_empty() {
            return Err(Error::Configuration("KAS key ID must not be empty"));
        }
        self.key_id = Some(key_id.to_owned());
        Ok(self)
    }

    /// Configures the single trusted KAS origin used in the archive.
    ///
    /// New archives record this origin. Readers require an exact match. Requests
    /// and bearer tokens still go to the configured transport endpoint.
    pub fn with_manifest_origin(mut self, origin: &str) -> Result<Self, Error> {
        self.manifest_origin = Some(validated_origin(origin)?.to_owned());
        Ok(self)
    }

    pub(crate) fn manifest_origin(&self) -> &str {
        self.manifest_origin.as_deref().unwrap_or(&self.endpoint)
    }

    fn request<T: DeserializeOwned>(&self, method: &str, body: impl Serialize) -> Result<T, Error> {
        let authorization = self
            .authorization
            .as_ref()
            .ok_or(Error::Configuration(
                "KAS credentials are required for this operation",
            ))?
            .header(&self.agent)?;
        let mut response = self
            .agent
            .post(format!("{}/kas.AccessService/{method}", self.endpoint))
            .header("Connect-Protocol-Version", "1")
            .header("Authorization", authorization.as_str())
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
                let error = read_json_object::<ConnectError>(&mut response, 4096);
                return match error {
                    Some(error) if error.code == "permission_denied" => {
                        Err(Error::PermissionDenied)
                    }
                    _ => Err(Error::Kas("unexpected HTTP 403")),
                };
            }
            _ => return Err(Error::Kas("unexpected HTTP status")),
        }
        read_json_object(&mut response, MAX_RESPONSE).ok_or(Error::Kas("invalid response"))
    }

    pub(crate) fn wrap(&self, dek: &[u8; 32]) -> Result<WrappedKey, Error> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct PublicKeyResponse {
            kid: String,
            public_key: String,
        }

        let algorithm = match self.key_algorithm {
            KasAlgorithm::Rsa2048 => "rsa:2048",
            KasAlgorithm::P256 => "ec:secp256r1",
        };
        let mut request = json!({"algorithm": algorithm});
        if let Some(key_id) = &self.key_id {
            request["kid"] = json!(key_id);
        }
        let response: PublicKeyResponse = match &self.wrapping_key {
            Some((kid, public_key)) => PublicKeyResponse {
                kid: kid.clone(),
                public_key: public_key.clone(),
            },
            None => self.request("PublicKey", request)?,
        };
        if response.kid.is_empty() {
            return Err(Error::Kas("expected a KAS key ID"));
        }
        if self.key_id.as_ref().is_some_and(|id| id != &response.kid) {
            return Err(Error::Kas("KAS returned a different key ID"));
        }

        let (ciphertext, ephemeral_public_key) = match self.key_algorithm {
            KasAlgorithm::Rsa2048 => {
                let key = PKey::public_key_from_pem(response.public_key.as_bytes())?;
                if key.bits() != 2048 || key.rsa().is_err() {
                    return Err(Error::Kas("expected an RSA-2048 KAS key"));
                }
                (wrap_rsa_key(&key, dek)?, None)
            }
            KasAlgorithm::P256 => {
                let key = ec::public_key(&response.public_key)
                    .map_err(|_| Error::Kas("expected a P-256 KAS key"))?;
                let (ephemeral, ciphertext) = ec::wrap(&key, dek)?;
                (STANDARD.encode(ciphertext), Some(ephemeral))
            }
        };
        Ok(WrappedKey {
            kid: response.kid,
            ciphertext,
            ephemeral_public_key,
        })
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
            session_public_key: Option<String>,
        }

        let (session, header) = match self.key_algorithm {
            KasAlgorithm::Rsa2048 => (PKey::from_rsa(Rsa::generate(2048)?)?, br#"{"alg":"RS256"}"#),
            KasAlgorithm::P256 => (ec::keypair()?, br#"{"alg":"ES256"}"#),
        };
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
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        let signature = match self.key_algorithm {
            KasAlgorithm::Rsa2048 => {
                let mut signer = Signer::new(MessageDigest::sha256(), &session)?;
                signer.set_rsa_padding(Padding::PKCS1)?;
                signer.update(signing_input.as_bytes())?;
                signer.sign_to_vec()?
            }
            KasAlgorithm::P256 => {
                let signer = ec::keypair()?;
                ec::sign_request(&signer, signing_input.as_bytes())?
            }
        };
        let signature = URL_SAFE_NO_PAD.encode(signature);
        let response: RewrapResponse = self.request(
            "Rewrap",
            json!({"signedRequestToken": format!("{signing_input}.{signature}")}),
        )?;
        let wrapped = STANDARD
            .decode(response.entity_wrapped_key)
            .map_err(|_| Error::Kas("invalid wrapped session key"))?;
        match self.key_algorithm {
            KasAlgorithm::Rsa2048 => unwrap_rsa_key(&session, &wrapped),
            KasAlgorithm::P256 => {
                let pem = response
                    .session_public_key
                    .as_deref()
                    .ok_or(Error::Kas("missing P-256 KAS session key"))?;
                let peer =
                    ec::public_key(pem).map_err(|_| Error::Kas("invalid P-256 KAS session key"))?;
                ec::unwrap(&session, &peer, &wrapped)
            }
        }
    }
}

pub(crate) struct WrappedKey {
    pub(crate) kid: String,
    pub(crate) ciphertext: String,
    pub(crate) ephemeral_public_key: Option<String>,
}

pub(crate) fn wrapped_key_length(kind: &str, ephemeral: Option<&str>) -> Result<usize, Error> {
    match (kind, ephemeral) {
        ("wrapped", None) => Ok(256),
        ("ec-wrapped", Some(pem)) => {
            ec::public_key(pem)?;
            Ok(ec::WRAPPED_LEN)
        }
        _ => Err(Error::Invalid("unsupported KAS key wrapping")),
    }
}

fn unwrap_rsa_key(session: &PKey<Private>, wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if wrapped.len() != 256 {
        return Err(Error::Kas("invalid wrapped session key size"));
    }
    let mut decrypt = Decrypter::new(session)?;
    decrypt.set_rsa_padding(Padding::PKCS1_OAEP)?;
    decrypt.set_rsa_oaep_md(MessageDigest::sha1())?;
    decrypt.set_rsa_mgf1_md(MessageDigest::sha1())?;
    let mut decoded = Zeroizing::new(vec![0; decrypt.decrypt_len(wrapped)?]);
    if decrypt.decrypt(wrapped, decoded.as_mut_slice())? != 32 {
        return Err(Error::Kas("invalid data key size"));
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&decoded[..32]);
    Ok(key)
}

fn read_json_object<T: DeserializeOwned>(response: &mut Response<Body>, limit: u64) -> Option<T> {
    let bytes = response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .ok()?;
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn http_agent() -> Agent {
    Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into()
}

fn validated_origin(origin: &str) -> Result<&str, Error> {
    if validated_url(origin, false)?.path() != "/" {
        return Err(Error::Configuration(
            "expected an HTTPS origin or loopback HTTP origin",
        ));
    }
    Ok(origin.strip_suffix('/').unwrap_or(origin))
}

fn validated_url(url: &str, allow_query: bool) -> Result<Uri, Error> {
    let invalid = || Error::Configuration("expected an HTTPS URL or loopback HTTP URL");
    if !url.is_ascii()
        || url
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        || url.contains(['#', '@', '\\'])
        || (!allow_query && url.contains('?'))
    {
        return Err(invalid());
    }
    let uri: Uri = url.parse().map_err(|_| invalid())?;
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
    if !valid_port
        || !(uri.scheme_str() == Some("https") || (uri.scheme_str() == Some("http") && loopback))
    {
        return Err(invalid());
    }
    Ok(uri)
}

fn wrap_rsa_key(key: &PKey<Public>, dek: &[u8; 32]) -> Result<String, Error> {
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
    fn explicit_bundle_public_key_wraps_without_producer_access() {
        let private = ec::keypair().unwrap();
        let public = String::from_utf8(private.public_key_to_pem().unwrap()).unwrap();
        let kas =
            KasConfig::from_public_key("https://producer.invalid", "bundle-key", &public).unwrap();
        assert_eq!(kas.manifest_origin(), "https://producer.invalid");
        let wrapped = kas.wrap(&[7; 32]).unwrap();
        assert_eq!(wrapped.kid, "bundle-key");
        let ephemeral = ec::public_key(wrapped.ephemeral_public_key.as_deref().unwrap()).unwrap();
        let ciphertext = STANDARD.decode(&wrapped.ciphertext).unwrap();
        assert_eq!(
            *ec::unwrap(&private, &ephemeral, &ciphertext).unwrap(),
            [7; 32]
        );
        assert!(
            kas.with_key_id("different-key")
                .unwrap()
                .wrap(&[7; 32])
                .is_err()
        );
    }

    #[test]
    fn explicit_bundle_key_rejects_invalid_material() {
        let private = ec::keypair().unwrap();
        let public = String::from_utf8(private.public_key_to_pem().unwrap()).unwrap();
        assert!(KasConfig::from_public_key("https://producer.invalid", "", &public).is_err());
        let other = openssl::ec::EcKey::generate(
            &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).unwrap(),
        )
        .unwrap();
        for pem in [
            "invalid".to_owned(),
            String::from_utf8(private.private_key_to_pem_pkcs8().unwrap()).unwrap(),
            String::from_utf8(
                PKey::from_ec_key(other)
                    .unwrap()
                    .public_key_to_pem()
                    .unwrap(),
            )
            .unwrap(),
            String::from_utf8(
                PKey::from_rsa(Rsa::generate(2048).unwrap())
                    .unwrap()
                    .public_key_to_pem()
                    .unwrap(),
            )
            .unwrap(),
        ] {
            assert!(
                KasConfig::from_public_key("https://producer.invalid", "bundle-key", &pem).is_err()
            );
        }
        assert!(
            KasConfig::from_public_key("http://producer.invalid", "bundle-key", &public).is_err()
        );
    }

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
