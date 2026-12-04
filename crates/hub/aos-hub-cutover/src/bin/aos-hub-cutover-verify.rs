//! Standalone CLI entry point for offline Hub topology-cutover bundle
//! generation, verifier materialization, and verification.

use clap::{Parser, Subcommand};

use aos_cli_ui::output::Printer;
use aos_hub_cutover::{
    AlreadyReported, GenerateArgs, MaterializeVerifierArgs, VerifyArgs, run, run_generate,
    run_materialize_verifier,
};

#[derive(Parser)]
#[command(
    name = "aos-hub-cutover-verify",
    about = "Offline Hub topology-cutover bundle verifier and generator"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Materialize the running executable into a fresh cutover bundle
    MaterializeVerifier(MaterializeVerifierArgs),
    /// Generate signed cutover bundle artifacts and manifest
    Generate(GenerateArgs),
    /// Verify a closed cutover bundle against an out-of-band root key
    Verify(VerifyArgs),
}

fn main() {
    let cli = Cli::parse();
    let printer = Printer::new(0, false, true);
    let result = match &cli.command {
        Command::MaterializeVerifier(args) => run_materialize_verifier(&printer, args),
        Command::Generate(args) => run_generate(&printer, args),
        Command::Verify(args) => run(&printer, args),
    };
    if let Err(err) = result {
        if let Some(reported) = err.downcast_ref::<AlreadyReported>() {
            std::process::exit(reported.exit_code);
        }
        printer.error(&format!("{err:#}"));
        std::process::exit(1);
    }
}
