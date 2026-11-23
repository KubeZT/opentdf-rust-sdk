use serde_json::Value;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(super) struct Exchange {
    pub request_line: &'static str,
    pub authorization: Option<String>,
    pub body: Option<&'static str>,
    pub response: Vec<u8>,
}

pub(super) fn response(
    status: &str,
    headers: &str,
    body: &str,
    content_length: Option<usize>,
) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
        content_length.unwrap_or(body.len())
    )
    .into_bytes()
}

pub(super) fn json_response(body: Value) -> Vec<u8> {
    response("200 OK", "", &body.to_string(), None)
}

pub(super) fn serve(exchanges: impl FnOnce(&str) -> Vec<Exchange>) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let exchanges = exchanges(&origin);
    let server = thread::spawn(move || {
        for exchange in exchanges {
            let mut stream = accept_request(&listener);
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim_end(), exchange.request_line);
            let mut auth = None;
            let mut length = 0;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                let header = line.trim_end();
                if header.is_empty() {
                    break;
                }
                let (name, value) = header.split_once(':').unwrap();
                if name.eq_ignore_ascii_case("authorization") {
                    auth = Some(value.trim().to_owned());
                }
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            assert_eq!(auth, exchange.authorization);
            if let Some(expected) = exchange.body {
                if expected.starts_with('{') {
                    let actual: Value = serde_json::from_slice(&body).unwrap();
                    let expected: Value = serde_json::from_str(expected).unwrap();
                    assert_eq!(actual, expected);
                } else {
                    assert_eq!(body, expected.as_bytes());
                }
            }
            stream.write_all(&exchange.response).unwrap();
        }
    });
    (origin, server)
}

fn accept_request(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "SDK did not send the expected request"
                );
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) => panic!("could not accept test request: {error}"),
        }
    }
}
