use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cat_vpn_core::ConnectionState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MgmtEvent {
    HoldWaiting,
    State {
        raw_state: String,
        mapped: ConnectionState,
        description: String,
        local_ip: Option<String>,
    },
    ByteCount {
        bytes_in: u64,
        bytes_out: u64,
    },
    WebAuthUrl(String),
    CrTextPrompt {
        echo: bool,
        prompt: String,
    },
    PasswordNeeded {
        kind: String,
    },
    PasswordVerificationFailed {
        kind: String,
        reason: String,
    },
    DynamicChallenge {
        flags: String,
        state_id: String,
        username: String,
        challenge_text: String,
    },
    Log {
        timestamp_secs: u64,
        level: String,
        message: String,
    },
    FatalError(String),
}

/// Escapes an argument for OpenVPN's management interface double-quoted strings.
pub fn format_mgmt_arg(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' => {}
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Parses a single line emitted by the OpenVPN 2.6 management interface.
pub fn parse_mgmt_line(line: &str) -> Option<MgmtEvent> {
    let line = line.trim_end_matches(&['\r', '\n'][..]);
    if line.starts_with(">HOLD:") {
        return Some(MgmtEvent::HoldWaiting);
    }

    if let Some(rest) = line.strip_prefix(">BYTECOUNT:") {
        let mut parts = rest.splitn(2, ',');
        let bytes_in = parts.next()?.trim().parse::<u64>().ok()?;
        let bytes_out = parts.next()?.trim().parse::<u64>().ok()?;
        return Some(MgmtEvent::ByteCount {
            bytes_in,
            bytes_out,
        });
    }

    if let Some(rest) = line.strip_prefix(">STATE:") {
        let parts: Vec<&str> = rest.split(',').collect();
        let raw_state = parts.get(1)?.trim().to_string();
        let description = parts.get(2).map(|s| s.trim()).unwrap_or("").to_string();
        let local_ip = parts
            .get(3)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mapped = match raw_state.as_str() {
            "CONNECTED" => ConnectionState::Connected,
            "AUTH_PENDING" => ConnectionState::WaitingForBrowserAuth,
            "RECONNECTING" => ConnectionState::Reconnecting,
            "EXITING" => {
                if description.to_ascii_lowercase().contains("auth") {
                    ConnectionState::Error
                } else {
                    ConnectionState::Disconnected
                }
            }
            _ => ConnectionState::Connecting,
        };

        return Some(MgmtEvent::State {
            raw_state,
            mapped,
            description,
            local_ip,
        });
    }

    if let Some(payload) = extract_infomsg_payload(line) {
        if let Some(evt) = parse_info_payload(payload) {
            return Some(evt);
        }
    }

    if let Some(rest) = line.strip_prefix(">PASSWORD:") {
        let rest_trimmed = rest.trim();
        if let Some(crv1) = find_crv1_payload(rest_trimmed) {
            if let Some(evt) = parse_crv1(crv1) {
                return Some(evt);
            }
        }
        if rest_trimmed.starts_with("Verification Succeeded:") {
            return None;
        }
        if rest_trimmed.starts_with("Verification Failed:") {
            let kind = extract_single_quoted(rest_trimmed).unwrap_or_else(|| "Auth".to_string());
            return Some(MgmtEvent::PasswordVerificationFailed {
                kind,
                reason: rest_trimmed.to_string(),
            });
        }
        if rest_trimmed.starts_with("Need ") {
            let kind = extract_single_quoted(rest_trimmed).unwrap_or_else(|| "Auth".to_string());
            return Some(MgmtEvent::PasswordNeeded { kind });
        }
        return None;
    }

    if let Some(rest) = line.strip_prefix(">FATAL:") {
        return Some(MgmtEvent::FatalError(rest.trim().to_string()));
    }

    if let Some(rest) = line.strip_prefix(">LOG:") {
        let mut parts = rest.splitn(3, ',');
        let ts = parts.next()?.trim().parse::<u64>().ok()?;
        let flags = parts.next().unwrap_or("").trim();
        let msg = parts.next().unwrap_or("").trim().to_string();

        if let Some(crv1) = find_crv1_payload(&msg) {
            if let Some(evt) = parse_crv1(crv1) {
                return Some(evt);
            }
        }

        let level = if flags.contains('F') || flags.contains('N') {
            "ERR"
        } else if flags.contains('W') {
            "WARN"
        } else {
            "INFO"
        }
        .to_string();

        return Some(MgmtEvent::Log {
            timestamp_secs: ts,
            level,
            message: msg,
        });
    }

    if let Some(crv1) = find_crv1_payload(line) {
        if let Some(evt) = parse_crv1(crv1) {
            return Some(evt);
        }
    }

    None
}

fn extract_infomsg_payload(line: &str) -> Option<&str> {
    if let Some(rest) = line
        .strip_prefix(">INFOMSG,")
        .or_else(|| line.strip_prefix(">INFOMSG:"))
        .or_else(|| line.strip_prefix(">INFO_PRE,"))
        .or_else(|| line.strip_prefix(">INFO_PRE:"))
    {
        return Some(rest);
    }
    if let Some(rest) = line.strip_prefix(">ECHO:") {
        if let Some((_, payload)) = rest.split_once(',') {
            return Some(payload);
        }
    }
    None
}

fn parse_info_payload(payload: &str) -> Option<MgmtEvent> {
    let trimmed = payload
        .trim()
        .strip_prefix("INFO_PRE,")
        .or_else(|| payload.trim().strip_prefix("INFO_PRE:"))
        .unwrap_or(payload.trim());

    if let Some(after_tag) = trimmed.strip_prefix("WEB_AUTH:") {
        if let Some((_flags, raw_url)) = after_tag.split_once(':') {
            let url = raw_url.trim();
            if !url.is_empty() {
                return Some(MgmtEvent::WebAuthUrl(url.to_string()));
            }
        }
        let url = after_tag.trim();
        if !url.is_empty() {
            return Some(MgmtEvent::WebAuthUrl(url.to_string()));
        }
    }

    if let Some(raw_url) = trimmed.strip_prefix("OPEN_URL:") {
        let url = raw_url.trim();
        if !url.is_empty() {
            return Some(MgmtEvent::WebAuthUrl(url.to_string()));
        }
    }

    if let Some(cr) = trimmed.strip_prefix("CR_TEXT:") {
        let mut parts = cr.splitn(2, ':');
        let flags = parts.next().unwrap_or("");
        let prompt = parts.next().unwrap_or("Enter verification code").trim();
        let echo = flags.split(',').any(|f| f.trim().eq_ignore_ascii_case("E"));
        return Some(MgmtEvent::CrTextPrompt {
            echo,
            prompt: if prompt.is_empty() {
                "Enter verification code".to_string()
            } else {
                prompt.to_string()
            },
        });
    }

    None
}

/// Parses `CRV1:<flags>:<state_id>:<username_b64>:<challenge_text>`.
pub fn parse_crv1(crv1: &str) -> Option<MgmtEvent> {
    let body = crv1.strip_prefix("CRV1:")?;
    let mut parts = body.splitn(4, ':');
    let flags = parts.next()?.trim().to_string();
    let state_id = parts.next()?.trim().to_string();
    let user_b64 = parts.next()?.trim();
    let challenge_text = parts.next().unwrap_or("").trim().to_string();

    let username = B64
        .decode(user_b64)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| user_b64.to_string());

    Some(MgmtEvent::DynamicChallenge {
        flags,
        state_id,
        username,
        challenge_text,
    })
}

fn find_crv1_payload(text: &str) -> Option<&str> {
    let idx = text.find("CRV1:")?;
    Some(&text[idx..])
}

fn extract_single_quoted(text: &str) -> Option<String> {
    let start = text.find('\'')?;
    let rest = &text[start + 1..];
    let end = rest.find('\'')?;
    Some(rest[..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_web_auth_colon_comma_and_echo_formats() {
        assert_eq!(
            parse_mgmt_line(">INFOMSG:WEB_AUTH::https://sso.example.com/auth?sid=123"),
            Some(MgmtEvent::WebAuthUrl(
                "https://sso.example.com/auth?sid=123".into()
            ))
        );
        assert_eq!(
            parse_mgmt_line(">INFOMSG,WEB_AUTH::https://sso.corp.vn/realms/main/auth"),
            Some(MgmtEvent::WebAuthUrl(
                "https://sso.corp.vn/realms/main/auth".into()
            ))
        );
        assert_eq!(
            parse_mgmt_line(">INFO_PRE,WEB_AUTH:extra:https://idp.corp/login"),
            Some(MgmtEvent::WebAuthUrl("https://idp.corp/login".into()))
        );
        assert_eq!(
            parse_mgmt_line(">ECHO:1700000000,WEB_AUTH::https://echo.corp/sso"),
            Some(MgmtEvent::WebAuthUrl("https://echo.corp/sso".into()))
        );
        assert_eq!(
            parse_mgmt_line(">INFOMSG:OPEN_URL:https://legacy.corp/login"),
            Some(MgmtEvent::WebAuthUrl("https://legacy.corp/login".into()))
        );
    }

    #[test]
    fn parses_cr_text_comma_and_crv1() {
        assert_eq!(
            parse_mgmt_line(">INFOMSG,CR_TEXT:E,R:Enter Google Authenticator code"),
            Some(MgmtEvent::CrTextPrompt {
                echo: true,
                prompt: "Enter Google Authenticator code".into(),
            })
        );

        let user_b64 = B64.encode("alice@corp.com");
        let line = format!(
            ">LOG:1700000000,N,AUTH_FAILED,CRV1:R:state123:{user_b64}:https://portal.awsapps.com/start"
        );
        assert_eq!(
            parse_mgmt_line(&line),
            Some(MgmtEvent::DynamicChallenge {
                flags: "R".into(),
                state_id: "state123".into(),
                username: "alice@corp.com".into(),
                challenge_text: "https://portal.awsapps.com/start".into(),
            })
        );
    }

    #[test]
    fn parses_state_bytecount_and_password() {
        assert_eq!(
            parse_mgmt_line(">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.6,203.0.113.5,,,"),
            Some(MgmtEvent::State {
                raw_state: "CONNECTED".into(),
                mapped: ConnectionState::Connected,
                description: "SUCCESS".into(),
                local_ip: Some("10.8.0.6".into()),
            })
        );
        assert_eq!(
            parse_mgmt_line(">BYTECOUNT:1024,2048"),
            Some(MgmtEvent::ByteCount {
                bytes_in: 1024,
                bytes_out: 2048,
            })
        );
        assert_eq!(
            parse_mgmt_line(">PASSWORD:Need 'Auth' username/password"),
            Some(MgmtEvent::PasswordNeeded {
                kind: "Auth".into(),
            })
        );
        assert_eq!(
            parse_mgmt_line(">PASSWORD:Need 'Private Key' password"),
            Some(MgmtEvent::PasswordNeeded {
                kind: "Private Key".into(),
            })
        );
        assert_eq!(
            parse_mgmt_line(">PASSWORD:Verification Succeeded: 'Auth'"),
            None
        );
        assert_eq!(
            parse_mgmt_line(">PASSWORD:Verification Succeeded: 'Private Key'"),
            None
        );
        assert_eq!(
            parse_mgmt_line(">PASSWORD:Verification Failed: 'Private Key'"),
            Some(MgmtEvent::PasswordVerificationFailed {
                kind: "Private Key".into(),
                reason: "Verification Failed: 'Private Key'".into(),
            })
        );
        assert_eq!(
            parse_mgmt_line(">PASSWORD:Verification Failed: 'Auth'"),
            Some(MgmtEvent::PasswordVerificationFailed {
                kind: "Auth".into(),
                reason: "Verification Failed: 'Auth'".into(),
            })
        );
        let user_b64_ok = B64.encode("alice");
        let crv1_fail = format!(
            ">PASSWORD:Verification Failed: 'Auth',CRV1:R,E:state1:{user_b64_ok}:Enter OTP"
        );
        assert_eq!(
            parse_mgmt_line(&crv1_fail),
            Some(MgmtEvent::DynamicChallenge {
                flags: "R,E".into(),
                state_id: "state1".into(),
                username: "alice".into(),
                challenge_text: "Enter OTP".into(),
            })
        );
    }

    #[test]
    fn escapes_mgmt_args() {
        assert_eq!(
            format_mgmt_arg(r#"pa"ss\word"#),
            r#""pa\"ss\\word""#
        );
    }
}
