//! Structured audit journal writer (`aos-audit` namespace).
//!
//! Writes directly to the journald native socket for namespace `aos-audit`
//! (`/run/systemd/journal.aos-audit/socket`). Never falls back to ignoring
//! failures: if an audit record cannot be delivered, the daemon returns
//! `unavailable` and mutates nothing (`Sandbox.Observe.unavailable_inert`).

use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

use aos_sandbox_core::report::AuditRecord;

/// Default native journald socket for the `aos-audit` namespace.
pub const AUDIT_JOURNAL_SOCKET: &str = "/run/systemd/journal.aos-audit/socket";

/// Appends one [`AuditRecord`] to the `aos-audit` journald socket.
///
/// # Errors
/// Returns an I/O error if the socket is missing, inaccessible, or rejects the datagram.
pub fn write_audit(socket_path: &Path, record: &AuditRecord) -> io::Result<()> {
    let mut payload = Vec::new();
    for (key, value) in record.fields() {
        if value.contains('\n') || value.contains('\0') {
            payload.extend_from_slice(key.as_bytes());
            payload.push(b'\n');
            let len = value.len() as u64;
            payload.extend_from_slice(&len.to_le_bytes());
            payload.extend_from_slice(value.as_bytes());
            payload.push(b'\n');
        } else {
            payload.extend_from_slice(key.as_bytes());
            payload.push(b'=');
            payload.extend_from_slice(value.as_bytes());
            payload.push(b'\n');
        }
    }

    let sock = UnixDatagram::unbound()?;
    sock.send_to(&payload, socket_path)?;
    Ok(())
}
