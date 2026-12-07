//! Bounded native activation process transport shared by metadata handlers.

use std::io;

use anyhow::{Result, ensure};
use aos_activation::activation::Invocation;
use aos_activation::provider::{
    ProviderLimits, read_bounded_document, validate_purpose_action, write_bounded_response,
};

const MAX_DOCUMENT_BYTES: u64 = ProviderLimits::CANONICAL.max_input_bytes;

pub(crate) fn read_invocation() -> Result<(String, Invocation)> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    ensure!(
        arguments.len() == 1,
        "expected apply, remove, or observe"
    );
    let purpose = &arguments[0];
    let input = read_bounded_document(io::stdin().lock(), MAX_DOCUMENT_BYTES)?;
    let invocation: Invocation = aos_core::json::from_slice(&input, "metadata invocation")?;
    validate_purpose_action(purpose, invocation.action)?;
    Ok((purpose.clone(), invocation))
}

pub(crate) fn write_response(value: &serde_json::Value) -> Result<()> {
    let output = aos_core::json::canonical_json(value)?;
    write_bounded_response(io::stdout().lock(), &output, MAX_DOCUMENT_BYTES as usize)
}
