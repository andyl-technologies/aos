//! `terrane` — client command-line interface for the Terrane content-addressed
//! tree store (`Terrane.Cli`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::process::ExitCode;

use terrane_cli::{Failure, execute, parse};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let invocation = match parse(&args) {
        Ok(inv) => inv,
        Err(err) => {
            let (code, about) = err.code();
            if about.is_empty() {
                eprintln!("terrane: {code}");
            } else {
                eprintln!("terrane: {code}: {}", about.join(" "));
            }
            return ExitCode::from(Failure::Usage.status());
        }
    };

    match execute(&invocation).await {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("terrane: {}", err.message);
            ExitCode::from(err.failure.status())
        }
    }
}
