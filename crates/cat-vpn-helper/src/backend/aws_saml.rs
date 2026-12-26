use crate::backend::BackendError;
use percent_encoding::percent_decode_str;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const MAX_HTTP_BYTES: usize = 256 * 1024;
// AWS Client VPN redirects SAML to a fixed local port, so only one browser
// sign-in can be served at a time across OpenVPN sessions.
static SAML_CALLBACK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SUCCESS_HTML: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Cat VPN</title><style>body{font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#f6f5f4;color:#241f31}main{background:#fff;padding:2rem 2.5rem;border-radius:16px;box-shadow:0 4px 24px rgba(0,0,0,.08);text-align:center;max-width:420px}h1{margin:0 0 .5rem;font-size:1.35rem}p{margin:0;color:#5e5c64;line-height:1.5}</style></head><body><main><h1>Authentication Received</h1><p>Cat VPN is finishing your connection. You can safely close this browser tab.</p></main></body></html>";

const BAD_REQUEST_HTML: &str = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nMissing SAMLResponse";

/// Waits for a single AWS Client VPN SAML POST callback on `127.0.0.1:35001`.
pub async fn await_saml_callback(
    bind_addr: &str,
    mut cancel_rx: oneshot::Receiver<()>,
) -> Result<String, BackendError> {
    let _callback_guard = SAML_CALLBACK_LOCK
        .try_lock()
        .map_err(|_| BackendError::Saml("Another browser sign-in is already in progress".into()))?;
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| BackendError::Saml(format!("Failed to bind {bind_addr}: {e}")))?;

    let deadline = tokio::time::sleep(Duration::from_secs(300));
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                return Err(BackendError::Saml("Cancelled while waiting for SAML login".into()));
            }
            _ = &mut deadline => {
                return Err(BackendError::Saml("Timed out waiting for SAML login (5 min)".into()));
            }
            accepted = listener.accept() => {
                let (mut stream, _) = accepted.map_err(|e| BackendError::Saml(e.to_string()))?;
                if let Some(saml) = handle_http_connection(&mut stream).await {
                    return Ok(saml);
                }
            }
        }
    }
}

async fn handle_http_connection(stream: &mut tokio::net::TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0_u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        let n = match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            _ => return None,
        };
        if buf.len() + n > MAX_HTTP_BYTES {
            let _ = stream.write_all(BAD_REQUEST_HTML.as_bytes()).await;
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);

        if header_end.is_none() {
            if let Some(pos) = find_header_end(&buf) {
                header_end = Some(pos);
                let headers = String::from_utf8_lossy(&buf[..pos]);
                content_length = parse_content_length(&headers).unwrap_or(0);
            }
        }

        if let Some(end) = header_end {
            let body_start = end + 4;
            if buf.len() >= body_start + content_length {
                break;
            }
        }
    }

    let end = header_end?;
    let body = String::from_utf8_lossy(&buf[end + 4..]);
    if let Some(saml) = parse_saml_post_body(&body) {
        let _ = stream.write_all(SUCCESS_HTML.as_bytes()).await;
        let _ = stream.shutdown().await;
        Some(saml)
    } else {
        let _ = stream.write_all(BAD_REQUEST_HTML.as_bytes()).await;
        let _ = stream.shutdown().await;
        None
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(headers: &str) -> Option<usize> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                return v.trim().parse::<usize>().ok();
            }
        }
    }
    None
}

/// Extracts URL-decoded `SAMLResponse` from an `application/x-www-form-urlencoded` body.
pub fn parse_saml_post_body(body: &str) -> Option<String> {
    for pair in body.trim().split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.trim() == "SAMLResponse" {
                let normalized = v.replace('+', " ");
                let decoded = percent_decode_str(&normalized).decode_utf8().ok()?;
                let s = decoded.trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_saml_form_body() {
        let body = "RelayState=abc&SAMLResponse=PHNhbWxwPlRFU1Q%3D%0A&SigAlg=rsa";
        assert_eq!(
            parse_saml_post_body(body),
            Some("PHNhbWxwPlRFU1Q=".to_string())
        );
        assert_eq!(parse_saml_post_body("foo=bar"), None);
    }

    #[tokio::test]
    async fn live_localhost_saml_callback() {
        // Bind ephemeral port 0 first to test HTTP handler directly, or test await_saml_callback on free port
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            handle_http_connection(&mut stream).await
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body = "SAMLResponse=TEST_TOKEN%2B123%3D";
        let req = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"));
        assert_eq!(server.await.unwrap(), Some("TEST_TOKEN+123=".to_string()));
    }

    #[tokio::test]
    async fn await_saml_callback_cancels_only_when_signaled() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap().to_string();
        drop(probe);

        let (cancel_tx, cancel_rx) = oneshot::channel();
        let task = tokio::spawn(async move { await_saml_callback(&addr, cancel_rx).await });

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !task.is_finished(),
            "SAML listener exited early before cancel signal"
        );

        cancel_tx.send(()).unwrap();
        let res = task.await.unwrap();
        assert!(res.is_err());
    }
}
