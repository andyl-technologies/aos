"""Source auditing and compatibility patchers for Bazel Maven bootstrap archives."""

from pathlib import Path
import sys


COMPILED_SIGNATURES = {
    bytes.fromhex(value)
    for value in (
        "7f454c46",  # ELF
        "cafebabe",  # Java class or Mach-O universal binary
        "feedface",
        "cefaedfe",
        "feedfacf",
        "cffaedfe",  # Mach-O
        "0061736d",  # WebAssembly
        "213c617263683e0a",  # ar archive
        "4d5a",  # PE executable
        "504b0304",
        "504b0506",  # nested ZIP archives
    )
}


def audit_source(target_dir: Path) -> None:
    """Reject source archives containing compiled binary payloads."""
    for path in target_dir.rglob("*"):
        if not path.is_file():
            continue
        with path.open("rb") as input_file:
            header = input_file.read(8)
        if any(header.startswith(signature) for signature in COMPILED_SIGNATURES):
            raise SystemExit(f"Compiled payload in source archive: {path}")


def legacy_enum_source(target_dir: Path) -> None:
    """Temporarily rename Commons Lang's Java 5 reserved 'enum' package in source."""
    for path in target_dir.rglob("*.java"):
        original = path.read_bytes()
        updated = original.replace(
            b"org.apache.commons.lang.enum",
            b"org.apache.commons.lang.en_m",
        )
        if updated != original:
            path.write_bytes(updated)


def legacy_enum_classes(target_dir: Path) -> None:
    """Restore Commons Lang's original 'enum' package identity in compiled classes."""
    for path in target_dir.rglob("*.class"):
        original = path.read_bytes()
        updated = original.replace(
            b"org/apache/commons/lang/en_m",
            b"org/apache/commons/lang/enum",
        ).replace(
            b"org.apache.commons.lang.en_m",
            b"org.apache.commons.lang.enum",
        )
        if updated != original:
            path.write_bytes(updated)

    temporary = target_dir / "org/apache/commons/lang/en_m"
    temporary.rename(target_dir / "org/apache/commons/lang/enum")


def repair_protobuf_syntax(target_dir: Path) -> None:
    """Replace removed Protobuf 36 FileDescriptor.Syntax calls in Truth Proto."""
    root = target_dir / "com/google/common/truth/extensions/proto"
    changes = {
        "FieldDescriptorValidator.java": (
            "fieldDescriptor.getContainingType().getFile().getSyntax() != Syntax.PROTO3",
            '!"proto3".equals(fieldDescriptor.getContainingType().getFile().toProto().getSyntax())',
        ),
        "ProtoTruthMessageDifferencer.java": (
            "fieldDescriptor.getFile().getSyntax() == Syntax.PROTO3",
            '"proto3".equals(fieldDescriptor.getFile().toProto().getSyntax())',
        ),
    }
    old_import = "import com.google.protobuf.Descriptors.FileDescriptor.Syntax;\n"
    for name, (old, new) in changes.items():
        path = root / name
        source = path.read_text()
        if source.count(old_import) != 1 or source.count(old) != 1:
            raise SystemExit(f"Unexpected Truth Protobuf source: {path}")
        path.write_text(source.replace(old_import, "").replace(old, new))


def repair_hamcrest_generics(target_dir: Path) -> None:
    """Spell out Hamcrest 1.3 wildcard generics for modern javac inference."""
    root = target_dir / "org/hamcrest/core"
    for name, method in (("AnyOf.java", "anyOf"), ("AllOf.java", "allOf")):
        path = root / name
        original = f"return {method}(Arrays.asList(matchers));"
        replacement = (
            f"return {name[:-5]}.<T>{method}("
            "Arrays.<Matcher<? super T>>asList(matchers));"
        )
        source = path.read_text()
        if source.count(original) != 1:
            raise SystemExit(f"Unexpected Hamcrest source: {path}")
        path.write_text(source.replace(original, replacement))


def repair_truth_subject_generics(target_dir: Path) -> None:
    """Update Compile Testing 0.18 Subject declarations to Truth's non-generic API."""
    root = target_dir / "com/google/testing/compile"
    changes = {
        "CompilationSubject.java": [
            ("extends Subject<CompilationSubject, Compilation>", "extends Subject"),
        ],
        "JavaFileObjectSubject.java": [
            ("extends Subject<JavaFileObjectSubject, JavaFileObject>", "extends Subject"),
        ],
        "JavaSourcesSubject.java": [
            (
                "extends Subject<JavaSourcesSubject, Iterable<? extends JavaFileObject>>",
                "extends Subject",
            ),
            ("extends Subject<SingleSourceAdapter, JavaFileObject>", "extends Subject"),
        ],
    }
    for name, replacements in changes.items():
        path = root / name
        contents = path.read_text()
        for old, new in replacements:
            if contents.count(old) != 1:
                raise SystemExit(f"Unexpected Compile Testing source: {path}")
            contents = contents.replace(old, new)
        path.write_text(contents)


COMMANDS = {
    "audit-source": audit_source,
    "legacy-enum-source": legacy_enum_source,
    "legacy-enum-classes": legacy_enum_classes,
    "repair-protobuf-syntax": repair_protobuf_syntax,
    "repair-hamcrest-generics": repair_hamcrest_generics,
    "repair-truth-subject-generics": repair_truth_subject_generics,
}


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in COMMANDS:
        valid = "|".join(sorted(COMMANDS))
        raise SystemExit(f"usage: {sys.argv[0]} <{valid}> <dir>")
    COMMANDS[sys.argv[1]](Path(sys.argv[2]))


if __name__ == "__main__":
    main()
