##! Exercises target-hosted Rust compilation and offline Cargo inside Linux.
{
  rust,
  llvm ? null,
}:
assert !(rust ? dev) || llvm != null;
  ''
    RUST_PREFIX=${rust}
    RUST_DEV_PREFIX=${
      if rust ? dev
      then rust.dev
      else ""
    }
    LLVM_TOOLS_PREFIX=${
      if rust ? dev
      then "${llvm}/bin"
      else ""
    }
  ''
  + builtins.readFile ./_linux-hosted-rust.sh
