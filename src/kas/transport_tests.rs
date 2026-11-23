use super::{
    Error, KasAlgorithm, KasConfig, MAX_RESPONSE, STANDARD, ec,
    test_server::{Exchange, response, serve},
};
use crate::{create_tdf, open_tdf};
use base64::Engine as _;
use serde_json::json;
use std::{fs, io, net::TcpListener, path::Path};

const ATTRIBUTE: &str = "https://example.com/attr/scope/value/dev";

#[derive(Clone, Copy, Debug)]
enum Method {
    PublicKey,
    Rewrap,
}

impl Method {
    fn exchange(self, response: Vec<u8>) -> Exchange {
        Exchange {
            request_line: match self {
                Self::PublicKey => "POST /kas.AccessService/PublicKey HTTP/1.1",
                Self::Rewrap => "POST /kas.AccessService/Rewrap HTTP/1.1",
            },
            authorization: Some("Bearer fixture-token".into()),
            body: match self {
                Self::PublicKey => Some(r#"{"algorithm":"ec:secp256r1"}"#),
                Self::Rewrap => None,
            },
            response,
        }
    }

    fn call(self, files: &Files, origin: &str) -> Result<(), Error> {
        let kas = kas(origin).with_manifest_origin(&files.archive_origin)?;
        let output = files.dir.path().join("result");
        match self {
            Self::PublicKey => {
                create_tdf(files.dir.path().join("plaintext"), output, &kas, ATTRIBUTE)
            }
            Self::Rewrap => open_tdf(files.dir.path().join("archive"), output, &kas),
        }
    }

    fn good_json(self, pem: &str) -> String {
        match self {
            Self::PublicKey => json!({"kid": "p256", "publicKey": pem}),
            Self::Rewrap => json!({
                "entityWrappedKey": STANDARD.encode([0; ec::WRAPPED_LEN]),
                "sessionPublicKey": pem
            }),
        }
        .to_string()
    }

    fn positional_json(self, pem: &str) -> String {
        match self {
            Self::PublicKey => json!(["p256", pem]),
            Self::Rewrap => json!([STANDARD.encode([0; ec::WRAPPED_LEN]), pem]),
        }
        .to_string()
    }

    fn duplicate_name(self) -> &'static str {
        match self {
            Self::PublicKey => r#""kid":"duplicate","#,
            Self::Rewrap => r#""entityWrappedKey":"duplicate","#,
        }
    }
}

struct Files {
    dir: tempfile::TempDir,
    archive_origin: String,
    pem: String,
}

impl Files {
    fn new() -> Self {
        let pem = String::from_utf8(ec::keypair().unwrap().public_key_to_pem().unwrap()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let plaintext = dir.path().join("plaintext");
        fs::write(&plaintext, b"fixture plaintext").unwrap();
        let (archive_origin, server) = serve(|_| {
            let body = Method::PublicKey.good_json(&pem);
            vec![Method::PublicKey.exchange(response("200 OK", "", &body, None))]
        });
        create_tdf(
            &plaintext,
            dir.path().join("archive"),
            &kas(&archive_origin),
            ATTRIBUTE,
        )
        .unwrap();
        server.join().unwrap();
        Self {
            dir,
            archive_origin,
            pem,
        }
    }

    fn assert_files_unchanged(&self) {
        fn file_names(dir: &Path) -> Vec<String> {
            let mut files: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            files.sort_unstable();
            files
        }

        assert_eq!(file_names(self.dir.path()), ["archive", "plaintext"]);
    }
}

fn kas(origin: &str) -> KasConfig {
    KasConfig::new(origin, "fixture-token")
        .unwrap()
        .with_key_algorithm(KasAlgorithm::P256)
}

fn with_reply(method: Method, files: &Files, reply: Vec<u8>) -> Result<(), Error> {
    let (origin, server) = serve(|_| vec![method.exchange(reply)]);
    let result = method.call(files, &origin);
    server.join().unwrap();
    files.assert_files_unchanged();
    result
}

#[test]
fn public_key_and_rewrap_never_follow_redirects() {
    let files = Files::new();
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let headers = format!("Location: http://{}/trap\r\n", trap.local_addr().unwrap());
    for method in [Method::PublicKey, Method::Rewrap] {
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let outcome = with_reply(method, &files, response(status, &headers, "", None));
            assert!(
                matches!(outcome, Err(Error::Kas("unexpected HTTP status"))),
                "{method:?} {status}: {outcome:?}"
            );
            assert_eq!(trap.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
    }
}

#[test]
fn public_key_and_rewrap_distinguish_denial_from_other_http_failures() {
    let files = Files::new();
    for method in [Method::PublicKey, Method::Rewrap] {
        let request = |status, body| with_reply(method, &files, response(status, "", body, None));
        assert!(matches!(
            request("401 Unauthorized", r#"{"code":"permission_denied"}"#),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            request("403 Forbidden", r#"{"code":"permission_denied"}"#),
            Err(Error::PermissionDenied)
        ));
        for body in [
            r#"{"code":"internal"}"#,
            r#"["permission_denied"]"#,
            r#"{"code":"permission_denied","code":"internal"}"#,
        ] {
            assert!(matches!(
                request("403 Forbidden", body),
                Err(Error::Kas("unexpected HTTP 403"))
            ));
        }
        assert!(matches!(
            request("503 Service Unavailable", r#"{"code":"permission_denied"}"#),
            Err(Error::Kas("unexpected HTTP status"))
        ));
    }
}

#[test]
fn public_key_and_rewrap_reject_malformed_and_truncated_success_responses() {
    let files = Files::new();
    for method in [Method::PublicKey, Method::Rewrap] {
        let valid = method.good_json(&files.pem);
        let duplicate = format!("{{{}{}", method.duplicate_name(), &valid[1..]);
        let oversized = format!(
            "{valid}{}",
            " ".repeat(MAX_RESPONSE as usize + 1 - valid.len())
        );
        for (body, content_length) in [
            ("{".to_owned(), None),
            (method.positional_json(&files.pem), None),
            (duplicate, None),
            (oversized, None),
            (valid.clone(), Some(valid.len() + 7)),
        ] {
            let reply = response("200 OK", "", &body, content_length);
            let result = with_reply(method, &files, reply);
            assert!(
                matches!(result, Err(Error::Kas("invalid response"))),
                "{method:?}: {result:?}"
            );
        }
    }
}

#[test]
fn public_key_accepts_a_valid_response_at_the_body_limit() {
    let files = Files::new();
    let valid = Method::PublicKey.good_json(&files.pem);
    let body = format!("{valid}{}", " ".repeat(MAX_RESPONSE as usize - valid.len()));
    let (origin, server) =
        serve(|_| vec![Method::PublicKey.exchange(response("200 OK", "", &body, None))]);
    Method::PublicKey.call(&files, &origin).unwrap();
    server.join().unwrap();
    assert!(files.dir.path().join("result").is_file());
    assert_eq!(fs::read_dir(files.dir.path()).unwrap().count(), 3);
}
