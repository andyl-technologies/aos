//! Prepares optional browser-console artifacts and computes the compile-time
//! content identity (`AOS_HUB_ASSET_VERSION`) shared by both runtimes.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Version marker for the handwritten wasm-bindgen bootstrap contract.
const CONSOLE_BOOTSTRAP_VERSION: &[u8] = b"bootstrap-api=object-v1\n";

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-env-changed=AOS_HUB_CONSOLE_JS");
    println!("cargo:rerun-if-env-changed=AOS_HUB_CONSOLE_WASM");
    println!("cargo:rerun-if-env-changed=AOS_HUB_CONSOLE_WASM_GZ");
    println!("cargo:rerun-if-env-changed=AOS_HUB_CONSOLE_CSS");
    println!("cargo:rerun-if-env-changed=AOS_HUB_UPLOAD_JS");
    println!("cargo:rerun-if-env-changed=AOS_HUB_UPLOAD_WASM");
    println!("cargo:rerun-if-env-changed=AOS_HUB_UPLOAD_WASM_GZ");

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "Cargo did not provide CARGO_MANIFEST_DIR",
        )
    })?);
    let output =
        PathBuf::from(env::var_os("OUT_DIR").ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "Cargo did not provide OUT_DIR")
        })?);

    let stylesheet = read_static(&manifest_dir, "src/web/static_assets/style.css")?;
    let app_js = read_static(&manifest_dir, "src/web/static_assets/app.js")?;
    let theme_js = read_static(&manifest_dir, "src/web/static_assets/theme.js")?;

    let hub_css = read_static(&manifest_dir, "src/web/static_assets/hub.css")?;
    let hub_js = read_static(&manifest_dir, "src/web/static_assets/hub.js")?;
    let passkey_js = read_static(&manifest_dir, "src/web/static_assets/passkey.js")?;

    let console_js = stage(
        "AOS_HUB_CONSOLE_JS",
        &output.join("hub-console.js"),
        b"document.body.textContent = 'The AOS Hub console asset is unavailable in this development build.';\n",
    )?;
    let console_wasm = read_optional("AOS_HUB_CONSOLE_WASM", &[])?;
    let console_wasm_gz = match env::var_os("AOS_HUB_CONSOLE_WASM_GZ") {
        Some(source) => {
            println!(
                "cargo:rerun-if-changed={}",
                PathBuf::from(&source).display()
            );
            fs::read(source)?
        }
        None => gzip_stored(&console_wasm),
    };
    write_staged(&output.join("hub-console_bg.wasm.gz"), &console_wasm_gz)?;
    let console_css = stage(
        "AOS_HUB_CONSOLE_CSS",
        &output.join("hub-console.css"),
        b"/* Console CSS is supplied by the production package. */\n",
    )?;

    let upload_script = read_static(&manifest_dir, "src/web/static_assets/upload.js")?;
    let upload_cache_script = read_static(&manifest_dir, "src/web/static_assets/upload-cache.js")?;
    let upload_registry_script =
        read_static(&manifest_dir, "src/web/static_assets/upload-registry.js")?;
    let upload_css = read_static(&manifest_dir, "src/web/static_assets/upload.css")?;
    let upload_engine = stage_upload_engine(&output)?;

    let mut hasher = Sha256::new();
    hasher.update(&stylesheet);
    hasher.update(&app_js);
    hasher.update(&theme_js);
    hasher.update(&hub_css);
    hasher.update(&hub_js);
    hasher.update(&passkey_js);
    hasher.update(&console_js);
    hasher.update(&console_wasm);
    hasher.update(&console_css);
    hasher.update(CONSOLE_BOOTSTRAP_VERSION);
    hasher.update(&upload_script);
    hasher.update(&upload_cache_script);
    hasher.update(&upload_registry_script);
    hasher.update(&upload_css);
    hasher.update(&upload_engine.script);
    hasher.update(&upload_engine.module);
    let digest = hasher.finalize();
    let version = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    );
    println!("cargo:rustc-env=AOS_HUB_ASSET_VERSION={version}");
    Ok(())
}

/// The browser upload engine as supplied by the package build.
struct UploadEngine {
    script: Vec<u8>,
    module: Vec<u8>,
}

/// Stages the upload engine, or empty files when the build supplies none.
///
/// `AOS_HUB_UPLOAD_ENGINE` tells the pages which it is, so a development build
/// without WebAssembly tools offers the command line instead of a panel that
/// cannot work.
fn stage_upload_engine(output: &Path) -> io::Result<UploadEngine> {
    let script = stage("AOS_HUB_UPLOAD_JS", &output.join("hub-upload.js"), &[])?;
    let module = read_optional("AOS_HUB_UPLOAD_WASM", &[])?;
    let compressed = match env::var_os("AOS_HUB_UPLOAD_WASM_GZ") {
        Some(_) => read_optional("AOS_HUB_UPLOAD_WASM_GZ", &[])?,
        None => gzip_stored(&module),
    };
    write_staged(&output.join("hub-upload_bg.wasm.gz"), &compressed)?;

    let availability = if script.is_empty() || module.is_empty() {
        "missing"
    } else {
        "present"
    };
    println!("cargo:rustc-env=AOS_HUB_UPLOAD_ENGINE={availability}");
    Ok(UploadEngine { script, module })
}

fn read_static(manifest_dir: &Path, relative: &str) -> io::Result<Vec<u8>> {
    let path = manifest_dir.join(relative);
    println!("cargo:rerun-if-changed={}", path.display());
    fs::read(path)
}

fn read_optional(variable: &str, fallback: &[u8]) -> io::Result<Vec<u8>> {
    match env::var_os(variable) {
        Some(source) => {
            println!(
                "cargo:rerun-if-changed={}",
                PathBuf::from(&source).display()
            );
            fs::read(source)
        }
        None => Ok(fallback.to_vec()),
    }
}

fn write_staged(destination: &Path, contents: &[u8]) -> io::Result<()> {
    // Store artifacts are read-only. Copying their permissions into OUT_DIR
    // makes the next incremental build unable to replace the staged assets.
    // Replace any older copied output and create a normal writable build file.
    match fs::remove_file(destination) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    fs::write(destination, contents)
}

fn stage(variable: &str, destination: &Path, fallback: &[u8]) -> io::Result<Vec<u8>> {
    let contents = read_optional(variable, fallback)?;
    write_staged(destination, &contents)?;
    Ok(contents)
}

/// Wraps `input` in a valid RFC 1952 gzip stream using uncompressed DEFLATE
/// stored blocks so local dev builds work without `[build-dependencies]` or
/// an external `gzip` binary. Production Nix builds pass `AOS_HUB_CONSOLE_WASM_GZ`
/// compressed at `gzip -9`.
fn gzip_stored(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 32);
    // RFC 1952 header: ID1, ID2, CM=deflate, FLG=0, MTIME=0, XFL=0, OS=unknown.
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
    if input.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        let mut chunks = input.chunks(u16::MAX as usize).peekable();
        while let Some(chunk) = chunks.next() {
            let bfinal = u8::from(chunks.peek().is_none());
            let len = chunk.len() as u16;
            out.push(bfinal);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    let crc = crc32_ieee(input);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(input.len() as u32).to_le_bytes());
    out
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Minimal pure-Rust FIPS 180-4 SHA-256 implementation so `build.rs` needs no
/// external `[build-dependencies]`.
struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0; 64],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(input.len() as u64);
        if self.buffer_len > 0 {
            let take = input.len().min(64 - self.buffer_len);
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&input[..take]);
            self.buffer_len += take;
            input = &input[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffer_len = input.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.update(&[0x80]);
        let pad_len = if self.buffer_len <= 56 {
            56 - self.buffer_len
        } else {
            120 - self.buffer_len
        };
        let zeros = [0u8; 64];
        let mut remaining = pad_len;
        while remaining > 0 {
            let step = remaining.min(64);
            self.update(&zeros[..step]);
            remaining -= step;
        }
        self.update(&total_bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}
