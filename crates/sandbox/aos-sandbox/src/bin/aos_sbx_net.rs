//! Privileged network namespace, veth, firewall, and conntrack helper (`aos-sbx-net`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match aos_sandbox::net_helper::run_net_helper(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("aos-sbx-net: {msg}");
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    }
}
