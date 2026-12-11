//! REAPI v2 `Capabilities` service handler.

use crate::grpc::{GrpcError, GrpcFrameReader};
use crate::proto::{
    ActionCacheUpdateCapabilities, COMPRESSOR_IDENTITY, CacheCapabilities, DIGEST_FUNCTION_SHA256,
    ExecutionCapabilities, GetCapabilitiesRequest, MAX_BATCH_TOTAL_SIZE_BYTES,
    SYMLINK_ABSOLUTE_PATH_ALLOWED, SemVer, ServerCapabilities,
};

use super::ReapiService;

impl ReapiService {
    pub(super) async fn get_capabilities(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<ServerCapabilities, GrpcError> {
        let _req: GetCapabilitiesRequest = reader.read_unary().await?;
        Ok(ServerCapabilities {
            cache_capabilities: Some(CacheCapabilities {
                digest_functions: vec![DIGEST_FUNCTION_SHA256],
                action_cache_update_capabilities: Some(ActionCacheUpdateCapabilities {
                    update_enabled: true,
                }),
                max_batch_total_size_bytes: MAX_BATCH_TOTAL_SIZE_BYTES,
                symlink_absolute_path_strategy: SYMLINK_ABSOLUTE_PATH_ALLOWED,
                supported_compressors: vec![COMPRESSOR_IDENTITY],
                supported_batch_update_compressors: vec![COMPRESSOR_IDENTITY],
            }),
            execution_capabilities: Some(ExecutionCapabilities {
                digest_function: DIGEST_FUNCTION_SHA256,
                exec_enabled: self.enable_execution,
                digest_functions: vec![DIGEST_FUNCTION_SHA256],
            }),
            low_api_version: Some(SemVer {
                major: 2,
                minor: 0,
                patch: 0,
                prerelease: String::new(),
            }),
            high_api_version: Some(SemVer {
                major: 2,
                minor: 3,
                patch: 0,
                prerelease: String::new(),
            }),
        })
    }
}
