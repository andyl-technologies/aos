//! Closed unsigned-image assembly manifest.
//!
//! Current v3 assemblies include the resolved kernel configuration, exact
//! initrd contract, and native deployment bundles as captured
//! inputs. Archived v1 assemblies retain their original file contract.
//!
//! ```json
//! {"schema_version":"aos.image.unsigned-assembly/v1",
//!  "platform":"x86_64-linux","system_variant":"production",
//!  "files":[{"id":"kernel","kind":"kernel","path":"inputs/kernel.nar",
//!  "size_bytes":1,"sha256":"sha256:..."}]}
//! ```

mod schema;
mod validate;

pub(crate) use schema::native_deployment_files;
pub use schema::{
    AssemblyFileKind, AssemblyFileV1, AssemblyToolV1, EfiFilenamesV1, ImageBudgetsV1,
    ImageCommandLinesV1, ImageLayoutV1, ImageSignerRolesV1, PartitionGuidsV1, PartitionTypeGuidsV1,
    SbatPolicyV1, UNSIGNED_IMAGE_ASSEMBLY_V1, UNSIGNED_IMAGE_ASSEMBLY_V3, UnsignedImageAssemblyV1,
};
pub(crate) use validate::validate_tool_spec;
