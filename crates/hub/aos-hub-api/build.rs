//! Generates the `aos.hub.v1` message structs and canonical ProtoJSON codecs.
//!
//! The generated prost messages and descriptor-driven pbjson codecs are shared
//! by the native Hub, Cloudflare Worker, and remote clients without linking a
//! Connect runtime into this wasm-clean type crate.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use prost::Message;
use prost_types::{field_descriptor_proto, DescriptorProto, FileDescriptorSet};

type BuildResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug)]
struct BuildFailure(String);

impl fmt::Display for BuildFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for BuildFailure {}

fn failure(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(BuildFailure(message.into()))
}

fn out_dir() -> BuildResult<PathBuf> {
    std::env::var_os("OUT_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| failure("prost-build: OUT_DIR is not set"))
}

fn main() -> BuildResult<()> {
    let proto_root = "../../../api/proto";
    let proto = format!("{proto_root}/aos/hub/v1/hub.proto");
    let descriptor_path = out_dir()?.join("aos.hub.v1.descriptor.bin");

    prost_build::Config::new()
        .skip_debug([
            ".aos.hub.v1.DirectPartGrant",
            ".aos.hub.v1.DirectRequiredHeader",
        ])
        .file_descriptor_set_path(&descriptor_path)
        .compile_protos(&[&proto], &[proto_root])?;

    let descriptor_bytes = std::fs::read(&descriptor_path)?;
    let descriptor = FileDescriptorSet::decode(descriptor_bytes.as_slice())?;
    pbjson_build::Builder::new()
        .register_descriptors(&descriptor_bytes)?
        .build(&[".aos.hub.v1"])?;

    preserve_protojson_integer_syntax()?;
    preserve_open_enum_numbers(&descriptor)?;
    preserve_protojson_null_as_unset()?;
    slim_pbjson_metadata()?;
    generate_connect_descriptors(&descriptor)?;

    println!("cargo:rerun-if-changed={proto}");
    Ok(())
}

fn generated_serde_path() -> BuildResult<PathBuf> {
    Ok(out_dir()?.join("aos.hub.v1.serde.rs"))
}

/// Routes every generated integer field through the exact ProtoJSON parser.
fn preserve_protojson_integer_syntax() -> BuildResult<()> {
    let path = generated_serde_path()?;
    let mut source = std::fs::read_to_string(&path)?;
    replace_at_least_once(
        &mut source,
        "::pbjson::private::NumberDeserialize<",
        "crate::ProtoJsonNumber<",
        "ProtoJSON integer decoder",
    )?;
    std::fs::write(path, source)?;
    Ok(())
}

/// Preserves unknown numeric proto3 enum values in every message field.
fn preserve_open_enum_numbers(descriptor: &FileDescriptorSet) -> BuildResult<()> {
    assert_open_enum_field_inventory(descriptor)?;
    let path = generated_serde_path()?;
    let mut source = std::fs::read_to_string(&path)?;

    for (enum_name, field_name, json_name) in [
        ("AccessClass", "access_class", "accessClass"),
        ("RegistryMirrorMode", "mode", "mode"),
        ("EndpointIngressKind", "ingress_kind", "ingressKind"),
        ("HubDeliveryKind", "delivery_kind", "deliveryKind"),
        ("ContainerRegistryPurgeFenceAction", "action", "action"),
        ("StorageAuthorityDesiredState", "state", "state"),
    ] {
        let serialize = format!(
            "            let v = {enum_name}::try_from(self.{field_name})\n\
             \x20               .map_err(|_| serde::ser::Error::custom(format!(\"Invalid variant {{}}\", self.{field_name})))?;\n\
             \x20           struct_ser.serialize_field(\"{json_name}\", &v)?;"
        );
        let serialize_replacement = format!(
            "            let v = crate::OpenEnum::<{enum_name}>::new(self.{field_name});\n\
             \x20           struct_ser.serialize_field(\"{json_name}\", &v)?;"
        );
        replace_at_least_once(
            &mut source,
            &serialize,
            &serialize_replacement,
            &format!("serialize {enum_name}.{field_name}"),
        )?;

        let deserialize =
            format!("{field_name}__ = Some(map_.next_value::<{enum_name}>()? as i32);");
        let deserialize_replacement = format!(
            "{field_name}__ = map_.next_value::<::std::option::Option<crate::OpenEnum<{enum_name}>>>()?.map(crate::OpenEnum::number);"
        );
        replace_at_least_once(
            &mut source,
            &deserialize,
            &deserialize_replacement,
            &format!("deserialize {enum_name}.{field_name}"),
        )?;
    }

    correct_repeated_open_enum(
        &mut source,
        "PolicyRetryCondition",
        "retry_on",
        "repeated PolicyRetryCondition",
    )?;
    correct_repeated_open_enum(
        &mut source,
        "PinResolutionAction",
        "allowed_actions",
        "repeated PinResolutionAction",
    )?;

    std::fs::write(path, source)?;
    Ok(())
}

fn correct_repeated_open_enum(
    source: &mut String,
    enum_name: &str,
    field_name: &str,
    context: &str,
) -> BuildResult<()> {
    let serialize = format!(
        "            let v = self.{field_name}.iter().cloned().map(|v| {{\n\
         \x20               {enum_name}::try_from(v)\n\
         \x20                   .map_err(|_| serde::ser::Error::custom(format!(\"Invalid variant {{}}\", v)))\n\
         \x20               }}).collect::<std::result::Result<Vec<_>, _>>()?;"
    );
    let serialize_replacement = format!(
        "            let v = self.{field_name}.iter().copied()\n\
         \x20               .map(crate::OpenEnum::<{enum_name}>::new)\n\
         \x20               .collect::<Vec<_>>();"
    );
    replace_exactly_once(
        source,
        &serialize,
        &serialize_replacement,
        &format!("serialize {context}"),
    )?;
    let deserialize = format!(
        "{field_name}__ = Some(map_.next_value::<Vec<{enum_name}>>()?.into_iter().map(|x| x as i32).collect());"
    );
    let deserialize_replacement = format!(
        "{field_name}__ = map_.next_value::<::std::option::Option<Vec<crate::OpenEnum<{enum_name}>>>>()?.map(|values| values.into_iter().map(crate::OpenEnum::number).collect());"
    );
    replace_exactly_once(
        source,
        &deserialize,
        &deserialize_replacement,
        &format!("deserialize {context}"),
    )
}

/// Fails closed when an enum field is added without an explicit correction.
fn assert_open_enum_field_inventory(descriptor: &FileDescriptorSet) -> BuildResult<()> {
    let mut actual = BTreeSet::new();
    for file in &descriptor.file {
        if file.package.as_deref() != Some("aos.hub.v1") {
            continue;
        }
        for message in &file.message_type {
            collect_enum_fields(message, "", &mut actual)?;
        }
    }
    let expected = [
        "EndpointRevisionSpec.ingress_kind:.aos.hub.v1.EndpointIngressKind:single",
        "HubPlacementTarget.delivery_kind:.aos.hub.v1.HubDeliveryKind:single",
        "HubPolicyRevisionTarget.delivery_kind:.aos.hub.v1.HubDeliveryKind:single",
        "PlacementPolicyReplicaGroup.access_class:.aos.hub.v1.AccessClass:single",
        "PlanContainerRegistryPurgeFenceRequest.action:.aos.hub.v1.ContainerRegistryPurgeFenceAction:single",
        "PolicyFailureContract.retry_on:.aos.hub.v1.PolicyRetryCondition:repeated",
        "RegistryMirror.mode:.aos.hub.v1.RegistryMirrorMode:single",
        "RegistryMirrorSpec.mode:.aos.hub.v1.RegistryMirrorMode:single",
        "TestPlacementPolicyRevisionRequest.access_class:.aos.hub.v1.AccessClass:single",
        "TopologyPinImpact.allowed_actions:.aos.hub.v1.PinResolutionAction:repeated",
        "ContainerRegistryPurgeFence.action:.aos.hub.v1.ContainerRegistryPurgeFenceAction:single",
        "SetStorageAuthorityAdmissionDecision.state:.aos.hub.v1.StorageAuthorityDesiredState:single",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<BTreeSet<_>>();
    if actual != expected {
        return Err(failure(format!(
            "pbjson-build: open-enum field inventory changed; expected {expected:?}, found {actual:?}"
        )));
    }
    Ok(())
}

fn collect_enum_fields(
    message: &DescriptorProto,
    prefix: &str,
    fields: &mut BTreeSet<String>,
) -> BuildResult<()> {
    let name = required_proto_identifier(message.name.as_deref(), "message")?;
    let qualified = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}.{name}")
    };
    for field in &message.field {
        if field.r#type == Some(field_descriptor_proto::Type::Enum as i32) {
            let field_name = required_proto_identifier(field.name.as_deref(), "field")?;
            let type_name = field.type_name.as_deref().ok_or_else(|| {
                failure(format!("enum field {qualified}.{field_name} has no type"))
            })?;
            let cardinality = if field.label == Some(field_descriptor_proto::Label::Repeated as i32)
            {
                "repeated"
            } else {
                "single"
            };
            fields.insert(format!(
                "{qualified}.{field_name}:{type_name}:{cardinality}"
            ));
        }
    }
    for nested in &message.nested_type {
        collect_enum_fields(nested, &qualified, fields)?;
    }
    Ok(())
}

/// Corrects null handling in generated ordinary field visitors.
fn preserve_protojson_null_as_unset() -> BuildResult<()> {
    let path = generated_serde_path()?;
    let mut source = std::fs::read_to_string(&path)?;
    replace_at_least_once(
        &mut source,
        "Some(map_.next_value()?)",
        "map_.next_value::<::std::option::Option<_>>()?",
        "nullable ordinary scalar or repeated field",
    )?;
    replace_at_least_once(
        &mut source,
        "Some(map_.next_value::<crate::ProtoJsonNumber<_>>()?.0)",
        "map_.next_value::<::std::option::Option<crate::ProtoJsonNumber<_>>>()?.map(|value| value.0)",
        "nullable ordinary numeric field",
    )?;
    replace_exactly_once(
        &mut source,
        "Some(\n                                map_.next_value::<std::collections::HashMap<_, _>>()?\n                            )",
        "map_.next_value::<::std::option::Option<std::collections::HashMap<_, _>>>()?",
        "nullable instance-settings map field",
    )?;
    std::fs::write(path, source)?;
    Ok(())
}

/// Strips redundant protobuf type-name and `FIELDS` diagnostic metadata from
/// generated `pbjson` serde impls while preserving exact ProtoJSON wire behavior.
fn slim_pbjson_metadata() -> BuildResult<()> {
    let path = generated_serde_path()?;
    let source = std::fs::read_to_string(&path)?;

    let mut out = String::with_capacity(source.len());
    let mut lines = source.lines();
    let mut stripped_const_fields = 0usize;
    let mut stripped_type_names = 0usize;

    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed == "const FIELDS: &[&str] = &[" {
            stripped_const_fields += 1;
            for inner in lines.by_ref() {
                if inner.trim() == "];" {
                    break;
                }
            }
            continue;
        }
        if trimmed == "const FIELDS: &[&str] = &[];" {
            stripped_const_fields += 1;
            continue;
        }

        if let Some((prefix, rest)) = line.split_once("serializer.serialize_struct(\"aos.hub.v1.")
            && let Some((_, suffix)) = rest.split_once('"')
        {
            stripped_type_names += 1;
            out.push_str(prefix);
            out.push_str("serializer.serialize_struct(\"\"");
            out.push_str(suffix);
            out.push('\n');
            continue;
        }

        if let Some((prefix, rest)) = line.split_once("formatter.write_str(\"struct aos.hub.v1.")
            && let Some((_, suffix)) = rest.split_once('"')
        {
            stripped_type_names += 1;
            out.push_str(prefix);
            out.push_str("formatter.write_str(\"struct\"");
            out.push_str(suffix);
            out.push('\n');
            continue;
        }

        if let Some((prefix, rest)) = line.split_once("deserializer.deserialize_struct(\"aos.hub.v1.")
            && rest.ends_with(", FIELDS, GeneratedVisitor)")
        {
            stripped_type_names += 1;
            out.push_str(prefix);
            out.push_str("deserializer.deserialize_map(GeneratedVisitor)\n");
            continue;
        }

        if let Some((prefix, suffix)) =
            line.split_once("write!(formatter, \"expected one of: {:?}\", &FIELDS)")
        {
            out.push_str(prefix);
            out.push_str("formatter.write_str(\"expected known value\")");
            out.push_str(suffix);
            out.push('\n');
            continue;
        }

        if line.contains("unknown_field(value, FIELDS)") {
            out.push_str(&line.replace("unknown_field(value, FIELDS)", "unknown_field(value, &[])"));
            out.push('\n');
            continue;
        }

        if line.contains("unknown_variant(value, FIELDS)") {
            out.push_str(
                &line.replace("unknown_variant(value, FIELDS)", "unknown_variant(value, &[])"),
            );
            out.push('\n');
            continue;
        }

        out.push_str(line);
        out.push('\n');
    }

    if stripped_const_fields == 0 || stripped_type_names == 0 {
        return Err(failure(format!(
            "pbjson-build: expected metadata to strip (fields={stripped_const_fields}, names={stripped_type_names})"
        )));
    }
    std::fs::write(path, out)?;
    Ok(())
}

fn replace_at_least_once(
    source: &mut String,
    old: &str,
    new: &str,
    context: &str,
) -> BuildResult<()> {
    let count = source.matches(old).count();
    if count == 0 {
        return Err(failure(format!(
            "pbjson-build: missing expected {context} fragment"
        )));
    }
    *source = source.replace(old, new);
    Ok(())
}

fn replace_exactly_once(
    source: &mut String,
    old: &str,
    new: &str,
    context: &str,
) -> BuildResult<()> {
    let count = source.matches(old).count();
    if count != 1 {
        return Err(failure(format!(
            "pbjson-build: expected one {context} fragment, found {count}"
        )));
    }
    *source = source.replacen(old, new, 1);
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ConnectMethod {
    path: String,
    service: String,
    method: String,
    input_type: String,
    output_type: String,
    input_fields: Vec<String>,
}

fn generate_connect_descriptors(descriptor: &FileDescriptorSet) -> BuildResult<()> {
    let methods = descriptor_connect_methods(descriptor)?;
    let mut generated = String::from(
        "/// One Connect RPC projected directly from the canonical descriptor.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub struct ConnectMethodDescriptor {\n\
         \x20   /// Canonical package-qualified Connect request path.\n\
         \x20   pub path: &'static str,\n\
         \x20   /// Protobuf service name without its package.\n\
         \x20   pub service: &'static str,\n\
         \x20   /// Protobuf RPC method name.\n\
         \x20   pub method: &'static str,\n\
         \x20   /// Fully qualified protobuf input message name.\n\
         \x20   pub input_type: &'static str,\n\
         \x20   /// Fully qualified protobuf output message name.\n\
         \x20   pub output_type: &'static str,\n\
         \x20   /// Canonical declaration-ordered protobuf input field names.\n\
         \x20   pub input_fields: &'static [&'static str],\n\
         }\n\
         /// Every Connect RPC declared by the canonical Hub descriptor.\n\
         pub const EXPECTED_CONNECT_METHODS: &[ConnectMethodDescriptor] = &[\n",
    );
    for method in &methods {
        generated.push_str("    ConnectMethodDescriptor { path: \"");
        generated.push_str(&method.path);
        generated.push_str("\", service: \"");
        generated.push_str(&method.service);
        generated.push_str("\", method: \"");
        generated.push_str(&method.method);
        generated.push_str("\", input_type: \"");
        generated.push_str(&method.input_type);
        generated.push_str("\", output_type: \"");
        generated.push_str(&method.output_type);
        generated.push_str("\", input_fields: &[");
        for field in &method.input_fields {
            generated.push('"');
            generated.push_str(field);
            generated.push_str("\",");
        }
        generated.push_str("] },\n");
    }
    generated.push_str(
        "];\n/// Every canonical Connect path, retained for router coverage.\n\
         pub const EXPECTED_CONNECT_PATHS: &[&str] = &[\n",
    );
    for method in &methods {
        generated.push_str("    \"");
        generated.push_str(&method.path);
        generated.push_str("\",\n");
    }
    generated.push_str("];\n");
    for method in &methods {
        generated.push_str("/// Canonical Connect path for the generated typed client method.\n");
        generated.push_str("pub const ");
        generated.push_str(&rust_constant_identifier(&format!(
            "{}_{}_PATH",
            method.service, method.method
        )));
        generated.push_str(": &str = \"");
        generated.push_str(&method.path);
        generated.push_str("\";\n");
    }
    std::fs::write(out_dir()?.join("connect_paths.rs"), generated)?;
    Ok(())
}

/// Converts a protobuf CamelCase name to one collision-resistant Rust constant.
fn rust_constant_identifier(value: &str) -> String {
    let characters = value.chars().collect::<Vec<_>>();
    let mut identifier = String::with_capacity(value.len() + 8);
    for (index, character) in characters.iter().copied().enumerate() {
        let previous = index.checked_sub(1).and_then(|index| characters.get(index));
        let next = characters.get(index + 1);
        let starts_word = character.is_ascii_uppercase()
            && previous.is_some_and(|previous| {
                previous.is_ascii_lowercase()
                    || previous.is_ascii_digit()
                    || (previous.is_ascii_uppercase()
                        && next.is_some_and(|next| next.is_ascii_lowercase()))
            });
        if starts_word && !identifier.ends_with('_') {
            identifier.push('_');
        }
        identifier.push(character.to_ascii_uppercase());
    }
    identifier
}

fn descriptor_connect_methods(descriptor: &FileDescriptorSet) -> BuildResult<Vec<ConnectMethod>> {
    let mut methods = Vec::new();
    let mut seen = BTreeSet::new();
    let mut message_fields = BTreeMap::new();
    for file in &descriptor.file {
        let package: &str = file.package.as_deref().unwrap_or_default();
        for message in &file.message_type {
            collect_message_fields(message, package, &mut message_fields)?;
        }
    }
    for file in &descriptor.file {
        let package: &str = file.package.as_deref().unwrap_or_default();
        if package != "aos.hub.v1" {
            continue;
        }
        for service in &file.service {
            let service_name = required_proto_identifier(service.name.as_deref(), "service")?;
            for method in &service.method {
                let method_name = required_proto_identifier(method.name.as_deref(), "method")?;
                let input_type = method.input_type.as_deref().ok_or_else(|| {
                    failure(format!("RPC {service_name}/{method_name} has no input"))
                })?;
                let output_type = method.output_type.as_deref().ok_or_else(|| {
                    failure(format!("RPC {service_name}/{method_name} has no output"))
                })?;
                let path = format!("/{package}.{service_name}/{method_name}");
                if !seen.insert(path.clone()) {
                    return Err(failure(format!("duplicate Connect path {path}")));
                }
                methods.push(ConnectMethod {
                    path,
                    service: service_name.to_owned(),
                    method: method_name.to_owned(),
                    input_type: input_type.to_owned(),
                    output_type: output_type.to_owned(),
                    input_fields: message_fields.get(input_type).cloned().ok_or_else(|| {
                        failure(format!(
                            "RPC {service_name}/{method_name} input is unresolved"
                        ))
                    })?,
                });
            }
        }
    }
    if methods.is_empty() {
        return Err(failure("aos.hub.v1 declares no RPC methods"));
    }
    methods.sort();
    Ok(methods)
}

fn collect_message_fields(
    message: &DescriptorProto,
    prefix: &str,
    messages: &mut BTreeMap<String, Vec<String>>,
) -> BuildResult<()> {
    let name = required_proto_identifier(message.name.as_deref(), "message")?;
    let qualified = format!(".{prefix}.{name}");
    let mut fields = Vec::with_capacity(message.field.len());
    for field in &message.field {
        fields.push(required_proto_identifier(field.name.as_deref(), "field")?.to_owned());
    }
    if messages.insert(qualified.clone(), fields).is_some() {
        return Err(failure(format!("duplicate protobuf message {qualified}")));
    }
    let nested_prefix = qualified.trim_start_matches('.');
    for nested in &message.nested_type {
        collect_message_fields(nested, nested_prefix, messages)?;
    }
    Ok(())
}

fn required_proto_identifier<'a>(value: Option<&'a str>, kind: &str) -> BuildResult<&'a str> {
    let value = value.ok_or_else(|| failure(format!("{kind} name is absent")))?;
    let mut bytes = value.bytes();
    let first = bytes
        .next()
        .ok_or_else(|| failure(format!("{kind} name is empty")))?;
    if !(first == b'_' || first.is_ascii_alphabetic())
        || !bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
    {
        return Err(failure(format!(
            "{kind} name {value:?} is not a protobuf identifier"
        )));
    }
    Ok(value)
}
