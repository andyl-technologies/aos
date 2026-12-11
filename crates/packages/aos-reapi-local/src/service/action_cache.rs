//! REAPI v2 `ActionCache` RPC handlers.

use crate::grpc::{GrpcCode, GrpcError, GrpcFrameReader};
use crate::proto::{
    ActionResult, GetActionResultRequest, UpdateActionResultRequest, validate_digest_function,
};

use super::{ReapiService, map_store_error};

impl ReapiService {
    pub(super) async fn get_action_result(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<ActionResult, GrpcError> {
        let req: GetActionResultRequest = reader.read_unary().await?;
        validate_digest_function(req.digest_function)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;
        let action_digest = req
            .action_digest
            .ok_or_else(|| GrpcError::new(GrpcCode::InvalidArgument, "missing action_digest"))?;
        let mut result = self
            .store
            .get_action_result(&action_digest)
            .map_err(map_store_error)?
            .ok_or_else(|| {
                GrpcError::new(
                    GrpcCode::NotFound,
                    format!("action result not found: {}", action_digest.hash),
                )
            })?;

        if req.inline_stdout
            && result.stdout_raw.is_empty()
            && let Some(digest) = &result.stdout_digest
            && let Some(bytes) = self.store.get_blob(digest).map_err(map_store_error)?
        {
            result.stdout_raw = bytes;
        }
        if req.inline_stderr
            && result.stderr_raw.is_empty()
            && let Some(digest) = &result.stderr_digest
            && let Some(bytes) = self.store.get_blob(digest).map_err(map_store_error)?
        {
            result.stderr_raw = bytes;
        }
        if !req.inline_output_files.is_empty() {
            for file in &mut result.output_files {
                if req.inline_output_files.iter().any(|p| p == &file.path)
                    && file.contents.is_empty()
                    && let Some(digest) = &file.digest
                    && let Some(bytes) = self.store.get_blob(digest).map_err(map_store_error)?
                {
                    file.contents = bytes;
                }
            }
        }
        Ok(result)
    }

    pub(super) async fn update_action_result(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<ActionResult, GrpcError> {
        let req: UpdateActionResultRequest = reader.read_unary().await?;
        validate_digest_function(req.digest_function)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;
        let action_digest = req
            .action_digest
            .ok_or_else(|| GrpcError::new(GrpcCode::InvalidArgument, "missing action_digest"))?;
        let result = req
            .action_result
            .ok_or_else(|| GrpcError::new(GrpcCode::InvalidArgument, "missing action_result"))?;
        self.store
            .put_action_result(&action_digest, &result)
            .map_err(map_store_error)?;
        Ok(result)
    }
}
