//! `terrane-bench` CLI binary with atomic heap allocation tracking, CSV/JSON
//! receipt export, and baseline diff reporting.

mod alloc_track;

use std::path::PathBuf;

use clap::Parser;
use terrane_bench::{
    BenchReceipt, compare_receipts, render_csv, render_summary_table, run_all_suites,
};

#[global_allocator]
static ALLOCATOR: alloc_track::TrackingAllocator = alloc_track::TrackingAllocator::new();

#[derive(Debug, Parser)]
#[command(name = "terrane-bench", about = "Hermetic Terrane benchmark harness")]
struct Cli {
    /// Run the fast smoke profile with shrunk iterations and fixture sizes
    #[arg(long)]
    quick: bool,

    /// Optional substring filter matching suite or benchmark names
    #[arg(long)]
    filter: Option<String>,

    /// Output directory where `measurements.csv` and `receipt.json` are written
    #[arg(long)]
    out: Option<PathBuf>,

    /// Path to a baseline `receipt.json` to compare against
    #[arg(long)]
    compare: Option<PathBuf>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let receipt = match run_all_suites(cli.quick, cli.filter.as_deref(), &ALLOCATOR).await {
        Ok(r) => r,
        Err(err) => {
            eprintln!("terrane-bench error: {err}");
            std::process::exit(1);
        }
    };

    if let Some(out_dir) = &cli.out
        && let Err(err) = write_outputs(out_dir, &receipt)
    {
        eprintln!(
            "failed to write benchmark outputs to {}: {err}",
            out_dir.display()
        );
        std::process::exit(1);
    }

    if let Some(baseline_path) = &cli.compare {
        let raw = match std::fs::read_to_string(baseline_path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("failed to read baseline {}: {err}", baseline_path.display());
                std::process::exit(1);
            }
        };
        let baseline: BenchReceipt = match serde_json::from_str(&raw) {
            Ok(b) => b,
            Err(err) => {
                eprintln!(
                    "failed to parse baseline {}: {err}",
                    baseline_path.display()
                );
                std::process::exit(1);
            }
        };
        println!("{}", compare_receipts(&baseline, &receipt));
    } else {
        println!("{}", render_summary_table(&receipt));
    }
}

fn write_outputs(
    out_dir: &PathBuf,
    receipt: &BenchReceipt,
) -> Result<(), terrane_bench::BenchError> {
    std::fs::create_dir_all(out_dir)?;
    let csv = render_csv(receipt);
    let json = serde_json::to_string_pretty(receipt)?;
    std::fs::write(out_dir.join("measurements.csv"), csv)?;
    std::fs::write(out_dir.join("receipt.json"), json)?;
    Ok(())
}
