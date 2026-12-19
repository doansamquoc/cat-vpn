use cat_vpn_core::POLKIT_ACTION_ID;
use std::collections::HashMap;
use zbus::zvariant::Value;
use zbus::Connection;

/// Verifies that the D-Bus caller is authorized for `io.github.catvpn.manage` via PolicyKit.
pub async fn check_caller_authorized(conn: &Connection, sender: &str) -> zbus::fdo::Result<()> {
    let dbus_proxy = zbus::fdo::DBusProxy::new(conn).await?;
    let bus_name: zbus::names::BusName<'_> = sender
        .try_into()
        .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("Invalid D-Bus sender: {e}")))?;
    let pid = dbus_proxy.get_connection_unix_process_id(bus_name).await?;

    // If caller is running as root (uid 0), allow directly without roundtrip.
    let uid = dbus_proxy
        .get_connection_unix_user(
            sender
                .try_into()
                .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("Invalid D-Bus sender: {e}")))?,
        )
        .await?;
    if uid == 0 {
        return Ok(());
    }

    let start_time = read_proc_start_time(pid).unwrap_or(0);
    let mut subject_details: HashMap<&str, Value<'_>> = HashMap::new();
    subject_details.insert("pid", Value::U32(pid));
    subject_details.insert("start-time", Value::U64(start_time));

    let subject: (&str, HashMap<&str, Value<'_>>) = ("unix-process", subject_details);
    let details: HashMap<&str, &str> = HashMap::new();

    let polkit_proxy = zbus::Proxy::new(
        conn,
        "org.freedesktop.PolicyKit1",
        "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority",
    )
    .await
    .map_err(|e| zbus::fdo::Error::Failed(format!("Polkit proxy error: {e}")))?;

    let (is_authorized, _is_challenge, _out_details): (bool, bool, HashMap<String, String>) =
        polkit_proxy
            .call(
                "CheckAuthorization",
                &(subject, POLKIT_ACTION_ID, details, 1_u32, ""),
            )
            .await
            .map_err(|e| zbus::fdo::Error::AccessDenied(format!("Polkit check failed: {e}")))?;

    if is_authorized {
        Ok(())
    } else {
        Err(zbus::fdo::Error::AccessDenied(
            "Not authorized to manage Cat VPN connections".to_string(),
        ))
    }
}

fn read_proc_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    // Field 3 is at index 0 after ') '; field 22 (starttime) is index 19.
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}
