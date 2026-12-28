use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use zeroize::Zeroize;

/// Maximum VICI payload size per strongSwan specification (512 KiB).
pub const MAX_VICI_PACKET_LEN: usize = 512 * 1024;

pub const DEFAULT_VICI_SOCKETS: &[&str] = &[
    "/run/charon.vici",
    "/var/run/charon.vici",
    "/run/strongswan/charon.vici",
];

// VICI packet types
const PKT_CMD_REQUEST: u8 = 0;
const PKT_CMD_RESPONSE: u8 = 1;
const PKT_CMD_UNKNOWN: u8 = 2;
const PKT_EVENT_REGISTER: u8 = 3;
const PKT_EVENT_UNREGISTER: u8 = 4;
const PKT_EVENT_CONFIRM: u8 = 5;
const PKT_EVENT_UNKNOWN: u8 = 6;
const PKT_EVENT: u8 = 7;

// VICI message element types
const ELEM_SECTION_START: u8 = 1;
const ELEM_SECTION_END: u8 = 2;
const ELEM_KEY_VALUE: u8 = 3;
const ELEM_LIST_START: u8 = 4;
const ELEM_LIST_ITEM: u8 = 5;
const ELEM_LIST_END: u8 = 6;

#[derive(Debug, Error)]
pub enum ViciError {
    #[error("VICI I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("VICI socket not found (is strongSwan charon-systemd running?)")]
    SocketNotFound,
    #[error("VICI protocol error: {0}")]
    Protocol(String),
    #[error("VICI command '{0}' is unknown to charon")]
    UnknownCommand(String),
    #[error("VICI event '{0}' is unknown to charon")]
    UnknownEvent(String),
    #[error("VICI command '{command}' failed: {message}")]
    CommandFailed { command: String, message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ViciSection {
    pub entries: Vec<ViciEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViciEntry {
    KeyValue(String, Vec<u8>),
    List(String, Vec<Vec<u8>>),
    Section(String, ViciSection),
}

impl ViciSection {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn kv(mut self, key: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        self.entries
            .push(ViciEntry::KeyValue(key.into(), value.into()));
        self
    }

    pub fn kv_str(self, key: impl Into<String>, value: impl AsRef<str>) -> Self {
        self.kv(key, value.as_ref().as_bytes().to_vec())
    }

    pub fn list(mut self, key: impl Into<String>, items: Vec<Vec<u8>>) -> Self {
        self.entries.push(ViciEntry::List(key.into(), items));
        self
    }

    pub fn list_strs(self, key: impl Into<String>, items: &[String]) -> Self {
        self.list(key, items.iter().map(|s| s.as_bytes().to_vec()).collect())
    }

    pub fn section(mut self, key: impl Into<String>, section: ViciSection) -> Self {
        self.entries.push(ViciEntry::Section(key.into(), section));
        self
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.entries.iter().find_map(|entry| match entry {
            ViciEntry::KeyValue(k, v) if k == key => std::str::from_utf8(v).ok(),
            _ => None,
        })
    }

    pub fn get_list_strs(&self, key: &str) -> Vec<String> {
        for entry in &self.entries {
            if let ViciEntry::List(k, items) = entry {
                if k == key {
                    return items
                        .iter()
                        .filter_map(|b| std::str::from_utf8(b).ok().map(ToString::to_string))
                        .collect();
                }
            }
        }
        Vec::new()
    }

    pub fn get_section(&self, key: &str) -> Option<&ViciSection> {
        self.entries.iter().find_map(|entry| match entry {
            ViciEntry::Section(k, sec) if k == key => Some(sec),
            _ => None,
        })
    }

    pub fn sections(&self) -> Vec<(&str, &ViciSection)> {
        self.entries
            .iter()
            .filter_map(|entry| match entry {
                ViciEntry::Section(k, sec) => Some((k.as_str(), sec)),
                _ => None,
            })
            .collect()
    }

    pub fn zeroize_values(&mut self) {
        for entry in &mut self.entries {
            match entry {
                ViciEntry::KeyValue(_, v) => v.zeroize(),
                ViciEntry::List(_, items) => {
                    for item in items {
                        item.zeroize();
                    }
                }
                ViciEntry::Section(_, sec) => sec.zeroize_values(),
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViciPacket {
    CmdRequest { name: String, msg: ViciSection },
    CmdResponse { msg: ViciSection },
    CmdUnknown,
    EventRegister { name: String },
    EventUnregister { name: String },
    EventConfirm,
    EventUnknown,
    Event { name: String, msg: ViciSection },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IkeSaInfo {
    pub name: String,
    pub unique_id: String,
    pub state: String,
    pub local_host: Option<String>,
    pub remote_host: Option<String>,
    pub local_vips: Vec<String>,
    pub children: BTreeMap<String, ChildSaInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChildSaInfo {
    pub name: String,
    pub state: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub local_ts: Vec<String>,
    pub remote_ts: Vec<String>,
}

pub fn discover_vici_socket() -> Option<PathBuf> {
    DEFAULT_VICI_SOCKETS
        .iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
}

pub fn encode_section(section: &ViciSection, out: &mut Vec<u8>) -> Result<(), ViciError> {
    for entry in &section.entries {
        match entry {
            ViciEntry::KeyValue(name, value) => {
                out.push(ELEM_KEY_VALUE);
                write_name(name, out)?;
                write_value(value, out)?;
            }
            ViciEntry::List(name, items) => {
                out.push(ELEM_LIST_START);
                write_name(name, out)?;
                for item in items {
                    out.push(ELEM_LIST_ITEM);
                    write_value(item, out)?;
                }
                out.push(ELEM_LIST_END);
            }
            ViciEntry::Section(name, sub) => {
                out.push(ELEM_SECTION_START);
                write_name(name, out)?;
                encode_section(sub, out)?;
                out.push(ELEM_SECTION_END);
            }
        }
    }
    Ok(())
}

fn write_name(name: &str, out: &mut Vec<u8>) -> Result<(), ViciError> {
    let bytes = name.as_bytes();
    let len = u8::try_from(bytes.len())
        .map_err(|_| ViciError::Protocol(format!("VICI identifier too long: '{name}'")))?;
    out.push(len);
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_value(value: &[u8], out: &mut Vec<u8>) -> Result<(), ViciError> {
    let len = u16::try_from(value.len())
        .map_err(|_| ViciError::Protocol("VICI value exceeds 65535 bytes".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

pub fn decode_section(bytes: &[u8]) -> Result<ViciSection, ViciError> {
    let mut cursor = 0;
    let section = decode_section_inner(bytes, &mut cursor, false)?;
    if cursor != bytes.len() {
        return Err(ViciError::Protocol("trailing bytes in VICI message".into()));
    }
    Ok(section)
}

fn decode_section_inner(
    bytes: &[u8],
    cursor: &mut usize,
    expect_end: bool,
) -> Result<ViciSection, ViciError> {
    let mut section = ViciSection::new();
    while *cursor < bytes.len() {
        let tag = bytes[*cursor];
        *cursor += 1;
        match tag {
            ELEM_SECTION_START => {
                let name = read_name(bytes, cursor)?;
                let sub = decode_section_inner(bytes, cursor, true)?;
                section.entries.push(ViciEntry::Section(name, sub));
            }
            ELEM_SECTION_END => {
                if !expect_end {
                    return Err(ViciError::Protocol("unexpected SECTION_END".into()));
                }
                return Ok(section);
            }
            ELEM_KEY_VALUE => {
                let name = read_name(bytes, cursor)?;
                let val = read_value(bytes, cursor)?;
                section.entries.push(ViciEntry::KeyValue(name, val));
            }
            ELEM_LIST_START => {
                let name = read_name(bytes, cursor)?;
                let mut items = Vec::new();
                loop {
                    if *cursor >= bytes.len() {
                        return Err(ViciError::Protocol("unterminated LIST".into()));
                    }
                    let ltag = bytes[*cursor];
                    *cursor += 1;
                    match ltag {
                        ELEM_LIST_ITEM => items.push(read_value(bytes, cursor)?),
                        ELEM_LIST_END => break,
                        other => {
                            return Err(ViciError::Protocol(format!(
                                "unexpected element tag {other} inside LIST"
                            )));
                        }
                    }
                }
                section.entries.push(ViciEntry::List(name, items));
            }
            other => {
                return Err(ViciError::Protocol(format!(
                    "unknown VICI element tag {other}"
                )));
            }
        }
    }
    if expect_end {
        return Err(ViciError::Protocol("unterminated SECTION".into()));
    }
    Ok(section)
}

fn read_name(bytes: &[u8], cursor: &mut usize) -> Result<String, ViciError> {
    if *cursor >= bytes.len() {
        return Err(ViciError::Protocol("truncated VICI name length".into()));
    }
    let len = bytes[*cursor] as usize;
    *cursor += 1;
    if *cursor + len > bytes.len() {
        return Err(ViciError::Protocol("truncated VICI name".into()));
    }
    let name = std::str::from_utf8(&bytes[*cursor..*cursor + len])
        .map_err(|_| ViciError::Protocol("non-UTF8 VICI name".into()))?
        .to_string();
    *cursor += len;
    Ok(name)
}

fn read_value(bytes: &[u8], cursor: &mut usize) -> Result<Vec<u8>, ViciError> {
    if *cursor + 2 > bytes.len() {
        return Err(ViciError::Protocol("truncated VICI value length".into()));
    }
    let len = u16::from_be_bytes([bytes[*cursor], bytes[*cursor + 1]]) as usize;
    *cursor += 2;
    if *cursor + len > bytes.len() {
        return Err(ViciError::Protocol("truncated VICI value".into()));
    }
    let val = bytes[*cursor..*cursor + len].to_vec();
    *cursor += len;
    Ok(val)
}

pub fn encode_packet(packet: &ViciPacket) -> Result<Vec<u8>, ViciError> {
    let mut payload = Vec::new();
    match packet {
        ViciPacket::CmdRequest { name, msg } => {
            payload.push(PKT_CMD_REQUEST);
            write_name(name, &mut payload)?;
            encode_section(msg, &mut payload)?;
        }
        ViciPacket::CmdResponse { msg } => {
            payload.push(PKT_CMD_RESPONSE);
            encode_section(msg, &mut payload)?;
        }
        ViciPacket::CmdUnknown => payload.push(PKT_CMD_UNKNOWN),
        ViciPacket::EventRegister { name } => {
            payload.push(PKT_EVENT_REGISTER);
            write_name(name, &mut payload)?;
        }
        ViciPacket::EventUnregister { name } => {
            payload.push(PKT_EVENT_UNREGISTER);
            write_name(name, &mut payload)?;
        }
        ViciPacket::EventConfirm => payload.push(PKT_EVENT_CONFIRM),
        ViciPacket::EventUnknown => payload.push(PKT_EVENT_UNKNOWN),
        ViciPacket::Event { name, msg } => {
            payload.push(PKT_EVENT);
            write_name(name, &mut payload)?;
            encode_section(msg, &mut payload)?;
        }
    }
    if payload.len() > MAX_VICI_PACKET_LEN {
        payload.zeroize();
        return Err(ViciError::Protocol(format!(
            "VICI packet exceeds maximum size ({} bytes)",
            MAX_VICI_PACKET_LEN
        )));
    }
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(&payload);
    payload.zeroize();
    Ok(framed)
}

pub fn decode_packet(payload: &[u8]) -> Result<ViciPacket, ViciError> {
    if payload.is_empty() {
        return Err(ViciError::Protocol("empty VICI packet".into()));
    }
    let pkt_type = payload[0];
    let mut cursor = 1;
    match pkt_type {
        PKT_CMD_REQUEST => {
            let name = read_name(payload, &mut cursor)?;
            let msg = decode_section(&payload[cursor..])?;
            Ok(ViciPacket::CmdRequest { name, msg })
        }
        PKT_CMD_RESPONSE => {
            let msg = decode_section(&payload[cursor..])?;
            Ok(ViciPacket::CmdResponse { msg })
        }
        PKT_CMD_UNKNOWN => Ok(ViciPacket::CmdUnknown),
        PKT_EVENT_REGISTER => {
            let name = read_name(payload, &mut cursor)?;
            Ok(ViciPacket::EventRegister { name })
        }
        PKT_EVENT_UNREGISTER => {
            let name = read_name(payload, &mut cursor)?;
            Ok(ViciPacket::EventUnregister { name })
        }
        PKT_EVENT_CONFIRM => Ok(ViciPacket::EventConfirm),
        PKT_EVENT_UNKNOWN => Ok(ViciPacket::EventUnknown),
        PKT_EVENT => {
            let name = read_name(payload, &mut cursor)?;
            let msg = decode_section(&payload[cursor..])?;
            Ok(ViciPacket::Event { name, msg })
        }
        other => Err(ViciError::Protocol(format!(
            "unknown VICI packet type {other}"
        ))),
    }
}

pub fn parse_ike_sa_event(msg: &ViciSection) -> Vec<IkeSaInfo> {
    let mut result = Vec::new();
    for (ike_name, ike_sec) in msg.sections() {
        let mut children = BTreeMap::new();
        if let Some(child_map) = ike_sec.get_section("child-sas") {
            for (child_key, child_sec) in child_map.sections() {
                let child_name = child_sec.get_str("name").unwrap_or(child_key).to_string();
                let bytes_in = child_sec
                    .get_str("bytes-in")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let bytes_out = child_sec
                    .get_str("bytes-out")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                children.insert(
                    child_key.to_string(),
                    ChildSaInfo {
                        name: child_name,
                        state: child_sec.get_str("state").unwrap_or("").to_string(),
                        bytes_in,
                        bytes_out,
                        local_ts: child_sec.get_list_strs("local-ts"),
                        remote_ts: child_sec.get_list_strs("remote-ts"),
                    },
                );
            }
        }
        result.push(IkeSaInfo {
            name: ike_name.to_string(),
            unique_id: ike_sec.get_str("uniqueid").unwrap_or("").to_string(),
            state: ike_sec.get_str("state").unwrap_or("").to_string(),
            local_host: ike_sec.get_str("local-host").map(ToString::to_string),
            remote_host: ike_sec.get_str("remote-host").map(ToString::to_string),
            local_vips: ike_sec.get_list_strs("local-vips"),
            children,
        });
    }
    result
}

pub struct ViciClient {
    stream: UnixStream,
}

impl ViciClient {
    pub async fn connect_default() -> Result<Self, ViciError> {
        let path = discover_vici_socket().ok_or(ViciError::SocketNotFound)?;
        Self::connect_path(&path).await
    }

    pub async fn connect_path(path: &Path) -> Result<Self, ViciError> {
        let stream = UnixStream::connect(path).await?;
        Ok(Self { stream })
    }

    async fn send_packet(&mut self, packet: &ViciPacket) -> Result<(), ViciError> {
        let mut framed = encode_packet(packet)?;
        let res = self.stream.write_all(&framed).await;
        framed.zeroize();
        res?;
        Ok(())
    }

    pub async fn recv_packet(&mut self) -> Result<ViciPacket, ViciError> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_VICI_PACKET_LEN {
            return Err(ViciError::Protocol(format!(
                "invalid VICI packet length {len}"
            )));
        }
        let mut payload = vec![0u8; len];
        self.stream.read_exact(&mut payload).await?;
        decode_packet(&payload)
    }

    pub async fn register_event(&mut self, name: &str) -> Result<(), ViciError> {
        self.send_packet(&ViciPacket::EventRegister {
            name: name.to_string(),
        })
        .await?;
        loop {
            match self.recv_packet().await? {
                ViciPacket::EventConfirm => return Ok(()),
                ViciPacket::EventUnknown => return Err(ViciError::UnknownEvent(name.to_string())),
                ViciPacket::Event { .. } => continue,
                other => {
                    return Err(ViciError::Protocol(format!(
                        "unexpected packet while registering event '{name}': {other:?}"
                    )));
                }
            }
        }
    }

    pub async fn unregister_event(&mut self, name: &str) -> Result<(), ViciError> {
        self.send_packet(&ViciPacket::EventUnregister {
            name: name.to_string(),
        })
        .await?;
        loop {
            match self.recv_packet().await? {
                ViciPacket::EventConfirm => return Ok(()),
                ViciPacket::EventUnknown => return Err(ViciError::UnknownEvent(name.to_string())),
                ViciPacket::Event { .. } => continue,
                other => {
                    return Err(ViciError::Protocol(format!(
                        "unexpected packet while unregistering event '{name}': {other:?}"
                    )));
                }
            }
        }
    }

    pub async fn request(
        &mut self,
        command: &str,
        mut msg: ViciSection,
    ) -> Result<ViciSection, ViciError> {
        let send_res = self
            .send_packet(&ViciPacket::CmdRequest {
                name: command.to_string(),
                msg: msg.clone(),
            })
            .await;
        msg.zeroize_values();
        send_res?;

        loop {
            match self.recv_packet().await? {
                ViciPacket::CmdResponse { msg } => return Ok(msg),
                ViciPacket::CmdUnknown => {
                    return Err(ViciError::UnknownCommand(command.to_string()));
                }
                ViciPacket::Event { .. } => continue,
                other => {
                    return Err(ViciError::Protocol(format!(
                        "unexpected packet for command '{command}': {other:?}"
                    )));
                }
            }
        }
    }

    pub async fn request_expect_success(
        &mut self,
        command: &str,
        msg: ViciSection,
    ) -> Result<ViciSection, ViciError> {
        let resp = self.request(command, msg).await?;
        if resp.get_str("success") == Some("no") {
            let errmsg = resp
                .get_str("errmsg")
                .unwrap_or("unknown strongSwan error")
                .to_string();
            return Err(ViciError::CommandFailed {
                command: command.to_string(),
                message: errmsg,
            });
        }
        Ok(resp)
    }

    /// Executes a command while streaming events of `event_name` into `on_event`.
    pub async fn request_with_events<F>(
        &mut self,
        command: &str,
        event_name: &str,
        mut msg: ViciSection,
        mut on_event: F,
    ) -> Result<ViciSection, ViciError>
    where
        F: FnMut(ViciSection),
    {
        self.register_event(event_name).await?;
        let send_res = self
            .send_packet(&ViciPacket::CmdRequest {
                name: command.to_string(),
                msg: msg.clone(),
            })
            .await;
        msg.zeroize_values();
        if let Err(e) = send_res {
            let _ = self.unregister_event(event_name).await;
            return Err(e);
        }

        let response = loop {
            match self.recv_packet().await {
                Ok(ViciPacket::Event { name, msg }) if name == event_name => on_event(msg),
                Ok(ViciPacket::Event { .. }) => {}
                Ok(ViciPacket::CmdResponse { msg }) => break Ok(msg),
                Ok(ViciPacket::CmdUnknown) => {
                    break Err(ViciError::UnknownCommand(command.to_string()));
                }
                Ok(other) => {
                    break Err(ViciError::Protocol(format!(
                        "unexpected packet during '{command}': {other:?}"
                    )));
                }
                Err(e) => break Err(e),
            }
        };

        let _ = self.unregister_event(event_name).await;
        response
    }

    pub async fn list_sas(
        &mut self,
        ike_filter: Option<&str>,
    ) -> Result<Vec<IkeSaInfo>, ViciError> {
        let mut req = ViciSection::new();
        if let Some(ike) = ike_filter {
            req = req.kv_str("ike", ike);
        }
        let mut sas = Vec::new();
        self.request_with_events("list-sas", "list-sa", req, |event| {
            sas.extend(parse_ike_sa_event(&event));
        })
        .await?;
        Ok(sas)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_nested_vici_section_and_packet() {
        let child = ViciSection::new()
            .list_strs("local_ts", &["dynamic".into()])
            .list_strs("remote_ts", &["0.0.0.0/0".into()])
            .kv_str("if_id_in", "53001")
            .kv_str("if_id_out", "53001");
        let conn = ViciSection::new()
            .kv_str("version", "2")
            .list_strs("remote_addrs", &["vpn.example.com".into()])
            .section("children", ViciSection::new().section("catvpn-c1", child));
        let root = ViciSection::new().section("catvpn-s1", conn);

        let pkt = ViciPacket::CmdRequest {
            name: "load-conn".into(),
            msg: root.clone(),
        };
        let framed = encode_packet(&pkt).unwrap();
        let len = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
        assert_eq!(len, framed.len() - 4);

        let decoded = decode_packet(&framed[4..]).unwrap();
        assert_eq!(decoded, pkt);
    }

    #[test]
    fn parses_list_sa_event_with_vips_and_byte_counters() {
        let child = ViciSection::new()
            .kv_str("name", "catvpn-c7")
            .kv_str("state", "INSTALLED")
            .kv_str("bytes-in", "123456")
            .kv_str("bytes-out", "654321")
            .list_strs("local-ts", &["10.8.0.5/32".into()])
            .list_strs("remote-ts", &["0.0.0.0/0".into()]);
        let ike = ViciSection::new()
            .kv_str("uniqueid", "4")
            .kv_str("state", "ESTABLISHED")
            .kv_str("local-host", "192.168.1.10")
            .kv_str("remote-host", "203.0.113.1")
            .list_strs("local-vips", &["10.8.0.5".into()])
            .section(
                "child-sas",
                ViciSection::new().section("catvpn-c7-1", child),
            );
        let msg = ViciSection::new().section("catvpn-s7", ike);

        let sas = parse_ike_sa_event(&msg);
        assert_eq!(sas.len(), 1);
        assert_eq!(sas[0].name, "catvpn-s7");
        assert_eq!(sas[0].state, "ESTABLISHED");
        assert_eq!(sas[0].local_vips, vec!["10.8.0.5"]);
        let child_sa = sas[0].children.get("catvpn-c7-1").unwrap();
        assert_eq!(child_sa.bytes_in, 123456);
        assert_eq!(child_sa.bytes_out, 654321);
        assert_eq!(child_sa.remote_ts, vec!["0.0.0.0/0"]);
    }

    #[test]
    fn rejects_truncated_and_oversized_vici_messages() {
        assert!(decode_packet(&[]).is_err());
        assert!(decode_packet(&[PKT_CMD_RESPONSE, ELEM_KEY_VALUE, 3, b'a']).is_err());
    }
}
