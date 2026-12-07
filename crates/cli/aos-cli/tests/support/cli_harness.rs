//! Shared CLI process, Git, Nix-tool, filesystem, and static HTTP helpers for `aos-cli` tests.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use std::ffi::OsString;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{Context as _, Result, bail, ensure};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Formats combined stdout and stderr from a child process.
pub fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    )
}

/// Ensures `output` succeeded, formatting stdout and stderr on failure.
pub fn require_success(output: &Output, label: &str) -> Result<()> {
    ensure!(
        output.status.success(),
        "{label} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    Ok(())
}

/// Asserts that `output` failed and its combined stdout/stderr contains `needle`.
pub fn assert_failure_contains(output: &Output, needle: &str) {
    assert!(!output.status.success(), "command unexpectedly succeeded");
    let text = output_text(output);
    assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
}

/// Renders CLI arguments for diagnostics while redacting token flag values.
pub fn display_arguments(arguments: &[&str]) -> String {
    let mut redact_next = false;
    arguments
        .iter()
        .map(|argument| {
            if redact_next {
                redact_next = false;
                "<redacted>".to_owned()
            } else {
                redact_next = matches!(*argument, "--token" | "--registry-token");
                (*argument).to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Converts `path` to `&str` or returns a contextual error.
pub fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .with_context(|| format!("path is not UTF-8: {}", path.display()))
}

/// Returns the Nix-style `<arch>-<os>` platform string for the current host.
pub fn current_platform() -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "arm" => "armv7l",
        other => other,
    };
    let os = match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        other => other,
    };
    format!("{arch}-{os}")
}

/// Locates `sh` on `PATH` for hermetic test wrapper scripts.
pub fn find_shell() -> Result<PathBuf> {
    let path = std::env::var_os("PATH").context("PATH must be set to locate sh")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("sh");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    bail!("sh not found in PATH");
}

/// Marks `path` executable (`0o755`) on Unix systems.
pub fn make_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("making {} executable", path.display()))?;
    }
    Ok(())
}

/// Restricts private key file permissions (`0o600`) on Unix systems.
pub fn restrict_private_key(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting permissions on {}", path.display()))?;
    }
    Ok(())
}

/// Atomically replaces or creates a Unix symlink `link -> target`.
#[cfg(unix)]
pub fn replace_symlink(target: &Path, link: &Path) -> Result<()> {
    use std::os::unix::fs::symlink;

    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent)?;
    }
    if link.symlink_metadata().is_ok() {
        fs::remove_file(link)?;
    }
    symlink(target, link).with_context(|| {
        format!(
            "creating symlink {} -> {}",
            link.display(),
            target.display()
        )
    })
}

/// Returns `PATH` with `prefix` prepended ahead of existing entries.
pub fn path_with_prefix_first(prefix: &Path) -> Result<OsString> {
    let mut paths = vec![prefix.to_path_buf()];
    if let Some(current) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&current));
    }
    std::env::join_paths(paths).context("joining PATH with prefix first")
}

/// Recursively copies `source` into `destination`.
pub fn copy_directory(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_directory(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Builds a `Command` for `apr` against an isolated `HOME` with deterministic Git identity.
pub fn apr_command(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_apr"));
    cmd.env("HOME", home)
        .env("USER", "registry-test")
        .env("LOGNAME", "registry-test")
        .env("GIT_AUTHOR_NAME", "Registry Test")
        .env("GIT_AUTHOR_EMAIL", "registry@example.com")
        .env("GIT_COMMITTER_NAME", "Registry Test")
        .env("GIT_COMMITTER_EMAIL", "registry@example.com")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    cmd
}

/// Builds a `Command` for `binary` insulated from host XDG/Git/system-config paths.
pub fn isolated_command(binary: &str, home: &Path) -> Command {
    let mut command = Command::new(binary);
    command
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("APM_SYSTEM_CONFIG_DIR", home.join("system-config"))
        .env("USER", "registry-test")
        .env("LOGNAME", "registry-test")
        .env("GIT_AUTHOR_NAME", "Registry Test")
        .env("GIT_AUTHOR_EMAIL", "registry@example.com")
        .env("GIT_COMMITTER_NAME", "Registry Test")
        .env("GIT_COMMITTER_EMAIL", "registry@example.com")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME");
    command
}

/// Runs `apr` against `home` and returns raw process output.
pub fn run_apr_output(home: &Path, args: &[&str]) -> Result<Output> {
    apr_command(home)
        .args(args)
        .output()
        .with_context(|| format!("running apr {}", display_arguments(args)))
}

/// Runs `apr` against `home`, requiring success and returning combined output text.
pub fn run_apr(home: &Path, args: &[&str]) -> Result<String> {
    let output = run_apr_output(home, args)?;
    require_success(&output, &format!("apr {}", display_arguments(args)))?;
    Ok(output_text(&output))
}

/// Runs `apr` against `home`, requiring non-zero exit status and returning raw output.
pub fn run_apr_err(home: &Path, args: &[&str]) -> Result<Output> {
    let output = run_apr_output(home, args)?;
    if output.status.success() {
        bail!(
            "apr {} unexpectedly succeeded",
            display_arguments(args)
        );
    }
    Ok(output)
}

/// Runs `apr` with `--json` and parses stdout as JSON.
pub fn run_apr_json(home: &Path, args: &[&str]) -> Result<Value> {
    let output = run_apr_output(home, args)?;
    require_success(&output, &format!("apr {}", display_arguments(args)))?;
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parsing JSON from apr {}", display_arguments(args)))
}

/// Runs `apm` with `HOME` and `APM_SYSTEM_CONFIG_DIR`, asserting clean stderr and parsing JSON.
pub fn run_apm_json(home: &Path, system_dir: &Path, args: &[&str], action: &str) -> Result<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_apm"))
        .env("HOME", home)
        .env("APM_SYSTEM_CONFIG_DIR", system_dir)
        .args(args)
        .output()
        .with_context(|| format!("running apm {action}"))?;
    require_success(&output, &format!("apm {action}"))?;
    assert!(
        String::from_utf8_lossy(&output.stderr).is_empty(),
        "JSON apm {action} should keep stderr clean:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parsing apm {action} JSON from stdout"))
}

/// Runs `git` inside `cwd` insulated from host global/system configuration and returns trimmed stdout.
pub fn git_stdout(cwd: &Path, args: &[&str], context: &str) -> Result<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("USER", "registry-test")
        .env("LOGNAME", "registry-test")
        .output()
        .with_context(|| format!("{context}: git {}", args.join(" ")))?;
    require_success(&output, context)?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Runs `git` inside `cwd` with full fixture author/committer identity and returns trimmed stdout.
pub fn git_with_identity(
    cwd: &Path,
    args: &[&str],
    configure_extra: impl FnOnce(&mut Command),
) -> Result<String> {
    let mut command = Command::new("git");
    command
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("USER", "registry-test")
        .env("LOGNAME", "registry-test")
        .env("GIT_AUTHOR_NAME", "Registry Test")
        .env("GIT_AUTHOR_EMAIL", "registry@example.com")
        .env("GIT_COMMITTER_NAME", "Registry Test")
        .env("GIT_COMMITTER_EMAIL", "registry@example.com")
        .args(args)
        .current_dir(cwd);
    configure_extra(&mut command);
    let output = command
        .output()
        .with_context(|| format!("running git {}", args.join(" ")))?;
    require_success(&output, &format!("git {}", args.join(" ")))?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Runs `git` inside `cwd` and returns raw stdout bytes.
pub fn git_output_bytes(cwd: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .with_context(|| format!("running git {}", args.join(" ")))?;
    require_success(&output, &format!("git {}", args.join(" ")))?;
    Ok(output.stdout)
}

/// Probes whether the available `git` binary supports `--object-format=sha256`.
pub fn git_supports_sha256(root: &Path) -> Result<bool> {
    let probe = root.join(".sha256-probe");
    fs::create_dir_all(&probe)?;
    match Command::new("git")
        .args(["init", "--object-format=sha256"])
        .current_dir(&probe)
        .output()
    {
        Ok(output) => Ok(output.status.success()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).context("running git init --object-format=sha256"),
    }
}

/// Configures local repo-scoped Git author/committer settings with commit signing disabled.
pub fn configure_fixture_git_identity(registry: &Path) -> Result<()> {
    git_stdout(
        registry,
        &["config", "user.name", "Registry Test"],
        "configuring fixture git user",
    )?;
    git_stdout(
        registry,
        &["config", "user.email", "registry@example.com"],
        "configuring fixture git email",
    )?;
    git_stdout(
        registry,
        &["config", "commit.gpgsign", "false"],
        "disabling fixture commit signing",
    )?;
    Ok(())
}

/// Holds a temporary directory containing `LD_LIBRARY_PATH`-sanitized `nix`/`nix-store` wrappers.
pub struct NixToolPath {
    _tmp: tempfile::TempDir,
    pub path: OsString,
}

/// Checks whether working `nix` and `nix-store` executables are discoverable.
pub fn nix_toolchain_available(context: &str) -> bool {
    let nix = find_working_tool("nix", "AOS_TEST_NIX");
    let nix_store = find_working_tool("nix-store", "AOS_TEST_NIX_STORE");
    if nix.is_some() && nix_store.is_some() {
        return true;
    }

    eprintln!("skipping {context}: no working nix/nix-store toolchain is available");
    false
}

/// Returns a `Command` targeting the discovered working `nix-store` executable.
pub fn nix_store_command() -> Result<Command> {
    let path = find_working_tool("nix-store", "AOS_TEST_NIX_STORE")
        .context("no working nix-store found")?;
    Ok(Command::new(path))
}

/// Creates a temporary `PATH` prefix with wrappers that clear `LD_LIBRARY_PATH` before running Nix.
pub fn nix_tool_path() -> Result<NixToolPath> {
    let tmp = tempfile::Builder::new()
        .prefix("aos-tools-")
        .tempdir()
        .context("creating Nix tool wrapper directory")?;
    let shell = find_shell()?;

    for (command, override_env) in [("nix", "AOS_TEST_NIX"), ("nix-store", "AOS_TEST_NIX_STORE")] {
        let real = find_working_tool(command, override_env)
            .with_context(|| format!("no working {command} found"))?;
        let wrapper = tmp.path().join(command);
        fs::write(
            &wrapper,
            format!(
                "#!{}\nunset LD_LIBRARY_PATH\nexec \"{}\" \"$@\"\n",
                shell.display(),
                real.display(),
            ),
        )
        .with_context(|| format!("writing {}", wrapper.display()))?;
        make_executable(&wrapper)?;
    }

    let mut paths = vec![tmp.path().to_path_buf()];
    if let Some(current) = std::env::var_os("PATH") {
        for path in std::env::split_paths(&current) {
            if !paths.iter().any(|existing| existing == &path) {
                paths.push(path);
            }
        }
    }

    Ok(NixToolPath {
        _tmp: tmp,
        path: std::env::join_paths(paths).context("joining PATH with Nix wrappers first")?,
    })
}

/// Returns the isolated `AOS_ROOT` / `NIX_STORE_DIR` environment variables for a test root.
pub fn nix_command_env(aos_root: &Path) -> Vec<(&'static str, String)> {
    let store_dir = nix_store_dir(aos_root);
    vec![
        ("AOS_ROOT", aos_root.display().to_string()),
        ("AOS_NIX_STORE_DIR", store_dir.display().to_string()),
        ("NIX_STORE_DIR", store_dir.display().to_string()),
        (
            "NIX_STATE_DIR",
            aos_root.join("var/nix").display().to_string(),
        ),
        (
            "NIX_LOG_DIR",
            aos_root.join("var/nix/log/nix").display().to_string(),
        ),
    ]
}

/// Computes the symlink-free Nix store directory associated with `aos_root`.
pub fn nix_store_dir(aos_root: &Path) -> PathBuf {
    aos_root
        .parent()
        .map(|parent| {
            std::fs::canonicalize(parent)
                .unwrap_or_else(|_| parent.to_path_buf())
                .join("shared-store")
        })
        .unwrap_or_else(|| aos_root.join("store"))
}

/// Creates and initializes an isolated Nix store under `aos_root`.
pub fn prepare_aos_root(aos_root: &Path) -> Result<()> {
    fs::create_dir_all(nix_store_dir(aos_root))?;
    fs::create_dir_all(aos_root.join("var/nix/log/nix"))?;
    let output = nix_store_command()?
        .env_remove("LD_LIBRARY_PATH")
        .envs(nix_command_env(aos_root))
        .arg("--init")
        .output()
        .context("running nix-store --init")?;
    require_success(&output, "nix-store --init")
}

fn find_working_tool(command: &str, override_env: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = std::env::var_os(override_env) {
        candidates.push(PathBuf::from(path));
    }
    for env_var in ["AOS_HOST_PATH", "PATH"] {
        let Some(path) = std::env::var_os(env_var) else {
            continue;
        };
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(command);
            if !candidates.iter().any(|seen| seen == &candidate) {
                candidates.push(candidate);
            }
        }
    }

    candidates
        .into_iter()
        .find(|candidate| candidate.is_file() && tool_reports_version(candidate))
}

fn tool_reports_version(candidate: &Path) -> bool {
    Command::new(candidate)
        .env_remove("LD_LIBRARY_PATH")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

/// Minimal loopback HTTP/1.1 static file server for `GET`/`HEAD` registry and cache fixtures.
pub struct StaticHttpServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl StaticHttpServer {
    /// Spawns a server serving files rooted at `root` on an ephemeral loopback port.
    pub async fn spawn(root: PathBuf) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("binding static fixture HTTP server")?;
        let addr = listener.local_addr().context("reading listener address")?;
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let root = root.clone();
                tokio::spawn(async move {
                    let _ = serve_one(stream, root).await;
                });
            }
        });
        Ok(Self { addr, task })
    }

    /// Returns the server's `http://<addr>/` base URL.
    pub fn base_url(&self) -> String {
        format!("http://{}/", self.addr)
    }
}

impl Drop for StaticHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_one(mut stream: TcpStream, root: PathBuf) -> Result<()> {
    // Read until the end of HTTP headers so segmented TCP writes cannot truncate paths.
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await.context("reading request")?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 64 * 1024 {
            break;
        }
    }
    if buf.is_empty() {
        return Ok(());
    }
    let request = String::from_utf8_lossy(&buf);
    let Some(line) = request.lines().next() else {
        return Ok(());
    };
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        write_response(&mut stream, 405, "Method Not Allowed", b"").await?;
        return Ok(());
    }

    let path = safe_path(&root, target)?;
    let Ok(metadata) = tokio::fs::metadata(&path).await else {
        write_response(&mut stream, 404, "Not Found", b"").await?;
        return Ok(());
    };
    if metadata.is_dir() {
        write_response(&mut stream, 403, "Forbidden", b"").await?;
        return Ok(());
    }

    let body = if method == "HEAD" {
        Vec::new()
    } else {
        tokio::fs::read(&path)
            .await
            .with_context(|| format!("reading {}", path.display()))?
    };
    let length = if method == "HEAD" {
        metadata.len() as usize
    } else {
        body.len()
    };
    write_response_with_length(&mut stream, 200, "OK", length, &body).await?;
    Ok(())
}

fn safe_path(root: &Path, target: &str) -> Result<PathBuf> {
    let path = target
        .split_once('?')
        .map(|(path, _)| path)
        .unwrap_or(target);
    let mut out = root.to_path_buf();
    for component in path.trim_start_matches('/').split('/') {
        if component.is_empty() {
            continue;
        }
        if component == "." || component == ".." || component.contains('\\') {
            bail!("unsafe request path {target}");
        }
        out.push(component);
    }
    Ok(out)
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> Result<()> {
    write_response_with_length(stream, status, reason, body.len(), body).await
}

async fn write_response_with_length(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    length: usize,
    body: &[u8],
) -> Result<()> {
    stream
        .write_all(
            format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .context("writing response headers")?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .context("writing response body")?;
    }
    Ok(())
}
