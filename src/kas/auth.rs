use super::{MAX_RESPONSE, read_json_object, validated_origin, validated_url};
use crate::Error;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fmt::Write,
    sync::Mutex,
    time::{Duration, Instant},
};
use ureq::{Agent, Body, http::Response};
use zeroize::Zeroizing;

pub(super) enum Authorization {
    Bearer(Zeroizing<String>),
    ClientCredentials(ClientCredentials),
}

impl Authorization {
    pub(super) fn bearer(token: String) -> Result<Self, Error> {
        let token = Zeroizing::new(token);
        if !valid_token(&token) {
            return Err(Error::Configuration("invalid bearer token"));
        }
        Ok(Self::Bearer(token))
    }

    pub(super) fn client_credentials(issuer: &str, id: &str, secret: &str) -> Result<Self, Error> {
        validated_url(issuer, false)?;
        if id.is_empty() || secret.is_empty() {
            return Err(Error::Configuration("missing OAuth client credentials"));
        }
        let username = form_component(id);
        let password = form_component(secret);
        let credentials = Zeroizing::new(format!("{}:{}", username.as_str(), password.as_str()));
        Ok(Self::ClientCredentials(ClientCredentials {
            issuer: issuer.to_owned(),
            basic: Zeroizing::new(format!("Basic {}", STANDARD.encode(credentials.as_bytes()))),
            state: Mutex::new(OAuthState::default()),
        }))
    }

    pub(super) fn header(&self, agent: &Agent) -> Result<Zeroizing<String>, Error> {
        match self {
            Self::Bearer(token) => Ok(Zeroizing::new(format!("Bearer {}", token.as_str()))),
            Self::ClientCredentials(client) => client.authorization(agent),
        }
    }
}

pub(super) struct ClientCredentials {
    issuer: String,
    basic: Zeroizing<String>,
    state: Mutex<OAuthState>,
}

#[derive(Default)]
struct OAuthState {
    endpoint: Option<String>,
    cached: Option<CachedToken>,
}

struct CachedToken {
    header: Zeroizing<String>,
    refresh_at: Instant,
}

#[derive(Deserialize)]
struct OidcConfiguration {
    issuer: String,
    token_endpoint: String,
    #[serde(default, deserialize_with = "present")]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    #[serde(default, deserialize_with = "present")]
    expires_in: Option<f64>,
}

fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl ClientCredentials {
    fn authorization(&self, agent: &Agent) -> Result<Zeroizing<String>, Error> {
        let mut state = self.state.lock().map_err(|_| Error::Authentication)?;
        if let Some(token) = &state.cached
            && Instant::now() < token.refresh_at
        {
            return Ok(token.header.clone());
        }

        if state.endpoint.is_none() {
            state.endpoint = Some(self.token_endpoint(agent)?);
        }
        let endpoint = state.endpoint.as_deref().ok_or(Error::Authentication)?;
        let start = Instant::now();
        let response = agent
            .post(endpoint)
            .header("Authorization", self.basic.as_str())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send("grant_type=client_credentials")
            .map_err(|_| Error::Authentication)?;
        let mut token: TokenResponse = read_json(response, || Error::Authentication)?;
        let access_token = Zeroizing::new(std::mem::take(&mut token.access_token));
        if !valid_token(&access_token) || !token.token_type.eq_ignore_ascii_case("Bearer") {
            return Err(Error::Authentication);
        }
        let header = Zeroizing::new(format!("Bearer {}", access_token.as_str()));
        state.cached = token
            .expires_in
            .map(|seconds| {
                if !seconds.is_finite() || seconds <= 0.0 {
                    return Err(Error::Authentication);
                }
                let seconds = seconds - 30.0_f64.min(seconds * 0.1);
                let ttl =
                    Duration::try_from_secs_f64(seconds).map_err(|_| Error::Authentication)?;
                let refresh_at = start.checked_add(ttl).ok_or(Error::Authentication)?;
                Ok(CachedToken {
                    header: header.clone(),
                    refresh_at,
                })
            })
            .transpose()?;
        Ok(header)
    }

    fn token_endpoint(&self, agent: &Agent) -> Result<String, Error> {
        let invalid = || Error::Configuration("invalid OIDC issuer metadata");
        let response = agent
            .get(format!(
                "{}/.well-known/openid-configuration",
                self.issuer.trim_end_matches('/')
            ))
            .call()
            .map_err(|_| invalid())?;
        let discovery: OidcConfiguration = read_json(response, invalid)?;
        if discovery.issuer != self.issuer
            || discovery
                .token_endpoint_auth_methods_supported
                .is_some_and(|methods| {
                    !methods.iter().any(|method| method == "client_secret_basic")
                })
        {
            return Err(invalid());
        }

        let issuer = validated_url(&self.issuer, false)?;
        let token = validated_url(&discovery.token_endpoint, true)?;
        let port = |uri: &ureq::http::Uri| {
            uri.port_u16()
                .unwrap_or(if uri.scheme_str() == Some("https") {
                    443
                } else {
                    80
                })
        };
        if issuer.scheme_str() != token.scheme_str()
            || !issuer
                .host()
                .unwrap_or("")
                .eq_ignore_ascii_case(token.host().unwrap_or(""))
            || port(&issuer) != port(&token)
        {
            return Err(Error::Configuration(
                "OAuth token endpoint must share the configured issuer's origin",
            ));
        }
        Ok(discovery.token_endpoint)
    }
}

pub(super) fn discover_platform(
    agent: &Agent,
    platform: &str,
    issuer: Option<&str>,
) -> Result<String, Error> {
    #[derive(Deserialize)]
    struct BaseKey {
        #[serde(default, alias = "kasUri", deserialize_with = "present")]
        kas_uri: Option<String>,
        #[serde(flatten)]
        other: BTreeMap<String, serde::de::IgnoredAny>,
    }

    #[derive(Deserialize)]
    struct PlatformConfiguration {
        base_key: Option<BaseKey>,
        platform_issuer: Option<String>,
    }

    let platform = validated_origin(platform)?;
    let platform_uses_https = validated_url(platform, false)?.scheme_str() == Some("https");
    if platform_uses_https
        && let Some(issuer) = issuer
        && validated_url(issuer, false)?.scheme_str() != Some("https")
    {
        return Err(Error::Configuration(
            "HTTPS platform requires an HTTPS OAuth issuer",
        ));
    }
    let invalid = || Error::Configuration("invalid OpenTDF platform discovery response");
    let response = agent
        .get(format!("{platform}/.well-known/opentdf-configuration"))
        .call()
        .map_err(|_| invalid())?;
    let discovery: PlatformConfiguration = read_json(response, invalid)?;
    if issuer.is_some_and(|issuer| Some(issuer) != discovery.platform_issuer.as_deref()) {
        return Err(Error::Configuration(
            "discovered platform issuer differs from the configured issuer",
        ));
    }
    let endpoint = match &discovery.base_key {
        Some(base) if base.kas_uri.is_none() && !base.other.is_empty() => return Err(invalid()),
        Some(base) => base.kas_uri.as_deref().unwrap_or(platform),
        None => platform,
    };
    let endpoint = validated_origin(endpoint)?;
    if platform_uses_https && validated_url(endpoint, false)?.scheme_str() != Some("https") {
        return Err(Error::Configuration(
            "discovered KAS endpoint must use HTTPS",
        ));
    }
    Ok(endpoint.to_owned())
}

fn read_json<T: DeserializeOwned>(
    mut response: Response<Body>,
    error: impl Fn() -> Error,
) -> Result<T, Error> {
    if response.status().as_u16() != 200 {
        return Err(error());
    }
    read_json_object(&mut response, MAX_RESPONSE).ok_or_else(error)
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte))
}

fn form_component(value: &str) -> Zeroizing<String> {
    let mut encoded = Zeroizing::new(String::new());
    for byte in value.bytes() {
        match byte {
            byte if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) => {
                encoded.push(char::from(byte));
            }
            b' ' => encoded.push('+'),
            _ => {
                let _ = write!(encoded, "%{byte:02X}");
            }
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        KasAlgorithm, KasConfig,
        kas::{
            ec, http_agent,
            test_server::{Exchange, json_response, response, serve},
        },
    };
    use serde_json::json;

    #[test]
    fn discovery_uses_the_advertised_kas_without_sending_a_bearer() {
        let (origin, server) = serve(|_| {
            vec![Exchange {
                request_line: "GET /.well-known/opentdf-configuration HTTP/1.1",
                authorization: None,
                body: Some(""),
                response: json_response(
                    json!({"base_key": {"kas_uri": "https://trusted-kas.example"}}),
                ),
            }]
        });
        let kas = KasConfig::discover(&origin, "fixture-token").unwrap();
        assert_eq!(kas.manifest_origin(), "https://trusted-kas.example");
        server.join().unwrap();
    }

    #[test]
    fn discovery_falls_back_when_the_platform_has_no_base_key() {
        for body in [
            json!({}),
            json!({"base_key": null}),
            json!({"base_key": {}}),
        ] {
            let (origin, server) = serve(|_| {
                vec![Exchange {
                    request_line: "GET /.well-known/opentdf-configuration HTTP/1.1",
                    authorization: None,
                    body: Some(""),
                    response: json_response(body),
                }]
            });
            let kas = KasConfig::discover(&origin, "fixture-token").unwrap();
            assert_eq!(kas.manifest_origin(), origin);
            server.join().unwrap();
        }
    }

    #[test]
    fn discovery_rejects_an_unexpected_issuer_before_oauth() {
        let (origin, server) = serve(|origin| {
            vec![Exchange {
                request_line: "GET /.well-known/opentdf-configuration HTTP/1.1",
                authorization: None,
                body: Some(""),
                response: json_response(json!({"platform_issuer": format!("{origin}/elsewhere")})),
            }]
        });
        let result = KasConfig::discover_with_client_credentials(
            &origin,
            &format!("{origin}/issuer"),
            "fixture-id",
            "fixture-secret",
        );
        assert!(matches!(
            result,
            Err(Error::Configuration(
                "discovered platform issuer differs from the configured issuer"
            ))
        ));
        server.join().unwrap();
    }

    #[test]
    fn https_platform_rejects_plaintext_issuer_before_discovery() {
        let result = KasConfig::discover_with_client_credentials(
            "https://127.0.0.1:1",
            "http://127.0.0.1:2/issuer",
            "fixture-id",
            "fixture-secret",
        );
        assert!(matches!(
            result,
            Err(Error::Configuration(
                "HTTPS platform requires an HTTPS OAuth issuer"
            ))
        ));
    }

    #[test]
    fn wrapping_requests_and_checks_a_pinned_kas_key_id() {
        let public_key = ec::keypair().unwrap().public_key_to_pem().unwrap();
        let public_key = String::from_utf8(public_key).unwrap();
        let (origin, server) = serve(|_| {
            let exchange = |body, kid| Exchange {
                request_line: "POST /kas.AccessService/PublicKey HTTP/1.1",
                authorization: Some("Bearer fixture-token".into()),
                body: Some(body),
                response: json_response(json!({"kid": kid, "publicKey": public_key})),
            };
            let pinned_request = r#"{"algorithm":"ec:secp256r1","kid":"pinned"}"#;
            vec![
                exchange(r#"{"algorithm":"ec:secp256r1"}"#, "default"),
                exchange(pinned_request, "pinned"),
                exchange(pinned_request, "other"),
            ]
        });
        let kas = KasConfig::new(&origin, "fixture-token")
            .unwrap()
            .with_key_algorithm(KasAlgorithm::P256);
        assert_eq!(kas.wrap(&[0; 32]).unwrap().kid, "default");
        let kas = kas.with_key_id("pinned").unwrap();
        assert_eq!(kas.wrap(&[0; 32]).unwrap().kid, "pinned");
        assert!(matches!(
            kas.wrap(&[0; 32]),
            Err(Error::Kas("KAS returned a different key ID"))
        ));
        assert!(matches!(
            kas.with_key_id(""),
            Err(Error::Configuration("KAS key ID must not be empty"))
        ));
        server.join().unwrap();
    }

    #[test]
    fn oauth_rejects_a_token_endpoint_outside_the_issuer_origin() {
        let (origin, server) = serve(|origin| {
            vec![Exchange {
                request_line: "GET /issuer/.well-known/openid-configuration HTTP/1.1",
                authorization: None,
                body: Some(""),
                response: json_response(json!({
                    "issuer": format!("{origin}/issuer"),
                    "token_endpoint": "https://another-origin.example/token"
                })),
            }]
        });
        let auth = Authorization::client_credentials(
            &format!("{origin}/issuer"),
            "fixture-id",
            "fixture-secret",
        )
        .unwrap();
        assert!(matches!(
            auth.header(&http_agent()),
            Err(Error::Configuration(
                "OAuth token endpoint must share the configured issuer's origin"
            ))
        ));
        server.join().unwrap();
    }

    fn oauth_exchange(response: Vec<u8>) -> (Authorization, std::thread::JoinHandle<()>) {
        let (origin, server) = serve(|origin| {
            vec![
                Exchange {
                    request_line: "GET /issuer/.well-known/openid-configuration HTTP/1.1",
                    authorization: None,
                    body: Some(""),
                    response: json_response(json!({
                        "issuer": format!("{origin}/issuer"),
                        "token_endpoint": format!("{origin}/issuer/token")
                    })),
                },
                Exchange {
                    request_line: "POST /issuer/token HTTP/1.1",
                    authorization: Some(format!(
                        "Basic {}",
                        STANDARD.encode(b"fixture-id:fixture-secret")
                    )),
                    body: Some("grant_type=client_credentials"),
                    response,
                },
            ]
        });
        let auth = Authorization::client_credentials(
            &format!("{origin}/issuer"),
            "fixture-id",
            "fixture-secret",
        )
        .unwrap();
        (auth, server)
    }

    #[test]
    fn oauth_never_forwards_client_credentials_to_a_redirect() {
        let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        trap.set_nonblocking(true).unwrap();
        let headers = format!("Location: http://{}/trap\r\n", trap.local_addr().unwrap());
        let (auth, server) = oauth_exchange(response("307 Temporary Redirect", &headers, "", None));
        assert!(matches!(
            auth.header(&http_agent()),
            Err(Error::Authentication)
        ));
        server.join().unwrap();
        assert_eq!(
            trap.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn oauth_rejects_malformed_and_unusable_token_responses() {
        let valid = r#"{"access_token":"fixture-token","token_type":"Bearer","expires_in":120}"#;
        let oversized = format!(
            "{valid}{}",
            " ".repeat(MAX_RESPONSE as usize + 1 - valid.len())
        );
        for (body, content_length) in [
            (r#"["fixture-token","Bearer",120]"#, None),
            (
                r#"{"access_token":"fixture-token","access_token":"duplicate","token_type":"Bearer"}"#,
                None,
            ),
            (r#"{"access_token":"","token_type":"Bearer"}"#, None),
            (
                r#"{"access_token":"invalid space","token_type":"Bearer"}"#,
                None,
            ),
            (
                r#"{"access_token":"fixture-token","token_type":"Basic"}"#,
                None,
            ),
            (
                r#"{"access_token":"fixture-token","token_type":"Bearer","expires_in":0}"#,
                None,
            ),
            (
                r#"{"access_token":"fixture-token","token_type":"Bearer","expires_in":-1}"#,
                None,
            ),
            (
                r#"{"access_token":"fixture-token","token_type":"Bearer","expires_in":"120"}"#,
                None,
            ),
            (
                r#"{"access_token":"fixture-token","token_type":"Bearer","expires_in":null}"#,
                None,
            ),
            (valid, Some(valid.len() + 7)),
            (&oversized, None),
        ] {
            let (auth, server) = oauth_exchange(response("200 OK", "", body, content_length));
            assert!(matches!(
                auth.header(&http_agent()),
                Err(Error::Authentication)
            ));
            server.join().unwrap();
        }
    }

    #[test]
    fn oauth_accepts_a_valid_response_at_the_body_limit() {
        let valid = r#"{"access_token":"fixture-token","token_type":"Bearer"}"#;
        let body = format!("{valid}{}", " ".repeat(MAX_RESPONSE as usize - valid.len()));
        let (auth, server) = oauth_exchange(response("200 OK", "", &body, None));
        assert_eq!(
            auth.header(&http_agent()).unwrap().as_str(),
            "Bearer fixture-token"
        );
        server.join().unwrap();
    }

    #[test]
    fn oauth_reuses_a_token_then_retries_after_refresh_failure() {
        let (origin, server) = serve(|origin| {
            let token = |access_token| Exchange {
                request_line: "POST /issuer/token HTTP/1.1",
                authorization: Some(format!(
                    "Basic {}",
                    STANDARD.encode(b"client%3Aid:fixture+%2B+secret")
                )),
                body: Some("grant_type=client_credentials"),
                response: json_response(json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": 120
                })),
            };
            vec![
                Exchange {
                    request_line: "GET /issuer/.well-known/openid-configuration HTTP/1.1",
                    authorization: None,
                    body: Some(""),
                    response: json_response(json!({
                        "issuer": format!("{origin}/issuer"),
                        "token_endpoint": format!("{origin}/issuer/token"),
                        "token_endpoint_auth_methods_supported": ["client_secret_basic"]
                    })),
                },
                token("first-token"),
                Exchange {
                    response: response("503 Service Unavailable", "", "", None),
                    ..token("unavailable")
                },
                token("second-token"),
            ]
        });
        let Authorization::ClientCredentials(client) = Authorization::client_credentials(
            &format!("{origin}/issuer"),
            "client:id",
            "fixture + secret",
        )
        .unwrap() else {
            panic!("expected client credentials");
        };
        let agent = http_agent();
        assert_eq!(
            client.authorization(&agent).unwrap().as_str(),
            "Bearer first-token"
        );
        assert_eq!(
            client.authorization(&agent).unwrap().as_str(),
            "Bearer first-token"
        );
        client
            .state
            .lock()
            .unwrap()
            .cached
            .as_mut()
            .unwrap()
            .refresh_at = Instant::now();
        assert!(matches!(
            client.authorization(&agent),
            Err(Error::Authentication)
        ));
        assert_eq!(
            client.authorization(&agent).unwrap().as_str(),
            "Bearer second-token"
        );
        server.join().unwrap();
    }
}
