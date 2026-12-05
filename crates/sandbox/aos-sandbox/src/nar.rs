//! Minimal pure-Rust NAR (Nix ARchive) serializer for workspace seeding (`--seed`).
//!
//! Serializes directories, regular files (with executable flag), and symbolic
//! links in canonical lexicographic order.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Streams a filesystem path as a canonical NAR archive into `writer`.
///
/// # Errors
/// Returns an I/O error if reading `path` or writing to `writer` fails.
pub fn write_nar(path: &Path, writer: &mut impl Write) -> io::Result<()> {
    write_str(writer, b"nix-archive-1")?;
    write_node(path, writer)
}

fn write_node(path: &Path, writer: &mut impl Write) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let ft = meta.file_type();

    write_str(writer, b"(")?;
    write_str(writer, b"type")?;

    if ft.is_dir() {
        write_str(writer, b"directory")?;
        let mut entries: Vec<(Vec<u8>, std::path::PathBuf)> = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let meta_child = fs::symlink_metadata(entry.path())?;
            let cft = meta_child.file_type();
            if cft.is_dir() || cft.is_file() || cft.is_symlink() {
                entries.push((entry.file_name().as_bytes().to_vec(), entry.path()));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, child_path) in entries {
            write_str(writer, b"entry")?;
            write_str(writer, b"(")?;
            write_str(writer, b"name")?;
            write_str(writer, &name)?;
            write_str(writer, b"node")?;
            write_node(&child_path, writer)?;
            write_str(writer, b")")?;
        }
    } else if ft.is_symlink() {
        write_str(writer, b"symlink")?;
        write_str(writer, b"target")?;
        let target = fs::read_link(path)?;
        write_str(writer, target.as_os_str().as_bytes())?;
    } else if ft.is_file() {
        write_str(writer, b"regular")?;
        if (meta.permissions().mode() & 0o100) != 0 {
            write_str(writer, b"executable")?;
            write_str(writer, b"")?;
        }
        write_str(writer, b"contents")?;
        let len = meta.len();
        writer.write_all(&len.to_le_bytes())?;
        let mut file = File::open(path)?;
        let copied = io::copy(&mut file, writer)?;
        if copied != len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file size changed during NAR streaming",
            ));
        }
        write_padding(writer, len)?;
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported file type at {}", path.display()),
        ));
    }

    write_str(writer, b")")
}

/// Reads a single NAR length-prefixed byte string (capped at `max_len`).
///
/// # Errors
/// Returns an I/O error on truncated input, invalid padding, or oversized string.
pub fn read_str(reader: &mut impl Read, max_len: usize) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 8];
    reader.read_exact(&mut len_buf)?;
    let len_u64 = u64::from_le_bytes(len_buf);
    let len = usize::try_from(len_u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "NAR length overflow"))?;
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("NAR field length {len} exceeds {max_len}"),
        ));
    }
    let mut data = vec![0u8; len];
    reader.read_exact(&mut data)?;
    read_padding(reader, len_u64)?;
    Ok(data)
}

/// Reads and verifies NAR 8-byte zero padding for a payload of `len` bytes.
///
/// # Errors
/// Returns an I/O error if padding bytes are missing or non-zero.
pub fn read_padding(reader: &mut impl Read, len: u64) -> io::Result<()> {
    let rem = (len % 8) as usize;
    if rem != 0 {
        let mut pad = [0u8; 8];
        let pad_len = 8 - rem;
        reader.read_exact(&mut pad[..pad_len])?;
        if pad[..pad_len].iter().any(|&b| b != 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-zero NAR padding",
            ));
        }
    }
    Ok(())
}

fn write_str(writer: &mut impl Write, data: &[u8]) -> io::Result<()> {
    let len = data.len() as u64;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(data)?;
    write_padding(writer, len)
}

fn write_padding(writer: &mut impl Write, len: u64) -> io::Result<()> {
    let rem = (len % 8) as usize;
    if rem != 0 {
        let zeros = [0u8; 8];
        writer.write_all(&zeros[..(8 - rem)])?;
    }
    Ok(())
}
