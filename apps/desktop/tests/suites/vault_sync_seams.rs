use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
};
use vard_desktop::vault_sync::{Backend, Target};
use vault_core::SecretString;

#[test]
fn webdav_and_s3_use_conditional_put_and_never_forward_credentials_on_redirect() {
    for backend in [
        Backend::Basic,
        Backend::Bearer,
        Backend::Presigned,
        Backend::S3,
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/bucket/vault.sync",
            listener.local_addr().unwrap()
        );
        let target = Target {
            backend,
            endpoint: SecretString::new(format!("{url}?read")),
            user: "user".into(),
            secret: SecretString::new("secret"),
            region: "eu-west-1".into(),
            put_url: SecretString::new(format!("{url}?write")),
        };
        let mut target = target;
        if backend != Backend::Presigned {
            target.endpoint = SecretString::new(url);
        }
        let server = thread::spawn(move || {
            for step in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut lines = Vec::new();
                loop {
                    let mut s = String::new();
                    assert_ne!(reader.read_line(&mut s).unwrap(), 0);
                    if s == "\r\n" {
                        break;
                    }
                    lines.push(s.trim().to_ascii_lowercase());
                }
                let request = lines.join("\n");
                match backend {
                    Backend::Basic => {
                        assert!(request.contains("authorization: basic dxnlcjpzzwnyzxq="))
                    }
                    Backend::Bearer => assert!(request.contains("authorization: bearer secret")),
                    Backend::Presigned => {
                        assert!(lines[0].contains(if step == 1 { "?write" } else { "?read" }))
                    }
                    Backend::S3 => assert!(
                        lines[0].contains("x-amz-signature=") && !request.contains("secret")
                    ),
                    _ => unreachable!(),
                }
                let response = match step {
                    0 => {
                        "200 OK\r\nConnection: close\r\nETag: \"v1\"\r\nContent-Length: 3\r\n\r\nold"
                    }
                    1 => {
                        assert!(request.contains("if-match: \"v1\""), "request:\n{request}");
                        let mut buf = [0; 3];
                        reader.read_exact(&mut buf).unwrap();
                        assert_eq!(&buf, b"new");
                        "412 Precondition Failed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    }
                    2 => {
                        "302 Found\r\nConnection: close\r\nLocation: /leak\r\nContent-Length: 0\r\n\r\n"
                    }
                    _ => "401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                };
                write!(stream, "HTTP/1.1 {response}").unwrap();
                stream.flush().unwrap();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });
        let mut transport = target.open().unwrap();
        let old = transport.pull().unwrap().unwrap();
        assert_eq!(&old.bytes, b"old");
        let push_err = transport.push(Some(&old.revision), b"new").unwrap_err();
        assert!(
            push_err.contains("另一台设备已更新数据"),
            "expected HTTP 412 conflict error, got: {push_err}"
        );
        for _ in 0..2 {
            let error = transport.pull().err().unwrap();
            assert!(!error.contains("secret") && !error.contains("?read"));
        }
        server.join().unwrap();
    }
}
