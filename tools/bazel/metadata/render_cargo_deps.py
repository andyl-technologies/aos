"""Renders a single offline Bazel crate repository from vendored Cargo sources.

Runs `cargo metadata --offline --locked` and the source-built `cargo-bazel`
generator against a Nix-vendored Cargo directory, then rewrites the rendered
rules into one self-contained Bazel repository (`@<repo>//crates/<crate>-<ver>`
plus top-level aliases `@<repo>//:<name>`). No generated BUILD files or locks
need to be committed to Git.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib


EXCLUDED_BAZEL_FILES = {"BUILD", "BUILD.bazel", "WORKSPACE", "WORKSPACE.bazel"}

# GPL-2.0-compatible permissive SPDX license identifiers allowed in the
# permissive-protocol domain. Apache-2.0 alone is excluded because it is
# incompatible with GPL-2.0-only.
PERMISSIVE_SPDX_IDENTIFIERS = frozenset(
    {
        "0BSD",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSL-1.0",
        "CC0-1.0",
        "ISC",
        "MIT",
        "MIT-0",
        "Unicode-3.0",
        "Unicode-DFS-2016",
        "Unlicense",
        "Zlib",
    }
)


def classify_spdx_license_domain(license_expr: str | None) -> str:
    """Classifies a Cargo SPDX expression into permissive-protocol or apache-host.

    Evaluates SPDX `OR`, `AND`, `WITH`, `/`, and parentheses conservatively,
    failing closed to `apache-host` when missing, malformed, or lacking a
    GPL-2.0-compatible permissive election.
    """
    if not license_expr or not license_expr.strip():
        return "apache-host"

    token_re = re.compile(r"\s*(\(|\)|/|[A-Za-z0-9.+-]+)")
    tokens: list[str] = []
    pos = 0
    while pos < len(license_expr):
        if license_expr[pos].isspace():
            pos += 1
            continue
        match = token_re.match(license_expr, pos)
        if not match:
            return "apache-host"
        tok = match.group(1)
        tokens.append("OR" if tok == "/" else tok)
        pos = match.end()

    if not tokens:
        return "apache-host"

    index = 0

    def parse_or() -> bool:
        nonlocal index
        value = parse_and()
        while index < len(tokens) and tokens[index] == "OR":
            index += 1
            rhs = parse_and()
            value = value or rhs
        return value

    def parse_and() -> bool:
        nonlocal index
        value = parse_atom()
        while index < len(tokens) and tokens[index] == "AND":
            index += 1
            rhs = parse_atom()
            value = value and rhs
        return value

    def parse_atom() -> bool:
        nonlocal index
        if index >= len(tokens):
            raise ValueError("unexpected end of SPDX expression")
        tok = tokens[index]
        if tok == "(":
            index += 1
            value = parse_or()
            if index >= len(tokens) or tokens[index] != ")":
                raise ValueError("unclosed parenthesis in SPDX expression")
            index += 1
            return value
        if tok in {")", "OR", "AND", "WITH"}:
            raise ValueError(f"unexpected SPDX token: {tok}")
        index += 1
        if index < len(tokens) and tokens[index] == "WITH":
            index += 1
            if index >= len(tokens) or tokens[index] in {"(", ")", "OR", "AND", "WITH"}:
                raise ValueError("missing SPDX exception identifier after WITH")
            index += 1
            return False
        return tok in PERMISSIVE_SPDX_IDENTIFIERS

    try:
        is_permissive = parse_or()
    except ValueError:
        return "apache-host"
    if index != len(tokens):
        return "apache-host"
    return "permissive-protocol" if is_permissive else "apache-host"


def resolve_spdx_crate_domains(crate_records: dict[str, tuple[str | None, str]]) -> dict[str, str]:
    """Computes final license domains with transitive promotion to apache-host.

    `crate_records` maps normalized crate directory name -> `(spdx_license, rewritten_build_text)`.
    Any crate referencing external `@aos_native` or workspace `@@//` targets or
    transitively depending on an `apache-host` crate is promoted to `apache-host`.
    """
    domains: dict[str, str] = {}
    internal_deps: dict[str, set[str]] = {}
    dep_pattern = re.compile(r'"//crates/([^/:"]+):')
    for crate_dir, (license_expr, build_text) in crate_records.items():
        domain = classify_spdx_license_domain(license_expr)
        if "@aos_native" in build_text or "@@//" in build_text:
            domain = "apache-host"
        domains[crate_dir] = domain
        internal_deps[crate_dir] = {
            dep for dep in dep_pattern.findall(build_text) if dep != crate_dir
        }

    changed = True
    while changed:
        changed = False
        for crate_dir, deps in internal_deps.items():
            if domains[crate_dir] == "permissive-protocol" and any(
                domains.get(dep) == "apache-host" for dep in deps
            ):
                domains[crate_dir] = "apache-host"
                changed = True
    return domains


def rewrite_bazel_text(text: str, repository_name: str, license_domain: str | None) -> str:
    """Rewrites multi-repo @<repo>__<crate>//: labels into local //crates/<crate>: labels."""
    pattern = re.compile(rf"@{re.escape(repository_name)}__([^/\"']+)//:")
    rewritten = pattern.sub(r"//crates/\1:", text)
    if license_domain is not None:
        marker = "    tags = [\n"
        if marker in rewritten:
            rewritten = rewritten.replace(
                marker,
                f'{marker}        "aos-license:{license_domain}",\n',
            )
    return rewritten


def materialize_crate_sources(source_dir: Path, dest_dir: Path) -> None:
    """Links or copies vendored crate sources while stripping any upstream Bazel files."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    has_nested_bazel_file = any(
        path.name in EXCLUDED_BAZEL_FILES and path.parent != source_dir
        for path in source_dir.rglob("*")
    )
    if not has_nested_bazel_file:
        for child in sorted(source_dir.iterdir()):
            if child.name in EXCLUDED_BAZEL_FILES:
                continue
            (dest_dir / child.name).symlink_to(child)
        return

    for path in sorted(source_dir.rglob("*")):
        if path.name in EXCLUDED_BAZEL_FILES:
            continue
        relative = path.relative_to(source_dir)
        target = dest_dir / relative
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(path)


def build_cargo_config(vendor: Path) -> str:
    """Renders an offline Cargo config pointing crates-io at the Nix vendor tree."""
    template = vendor / ".cargo/config.toml"
    if template.is_file():
        return template.read_text().replace("@vendor@", str(vendor))
    return (
        "[source.crates-io]\n"
        'replace-with = "vendored-sources"\n\n'
        "[source.vendored-sources]\n"
        f'directory = "{vendor}"\n'
    )


def _matches_crate_manifest(directory: Path, name: str, version: str) -> bool:
    manifest = directory / "Cargo.toml"
    if not manifest.is_file():
        return False
    package = tomllib.loads(manifest.read_text()).get("package", {})
    return package.get("name") == name and package.get("version") == version


def find_vendored_crate_dir(vendor: Path, crate_id: str) -> Path:
    """Locates the unpacked directory for `<name>-<version>` inside Cargo vendor output."""
    direct = vendor / crate_id
    if direct.is_dir():
        return direct
    for candidate in sorted(vendor.glob(f"source-*/{crate_id}")):
        if candidate.is_dir():
            return candidate
    # `cargo vendor` omits the version suffix when only one version of a crate is vendored.
    match = re.match(r"^(?P<name>.+)-(?P<version>\d.+)$", crate_id)
    if match:
        name = match.group("name")
        version = match.group("version")
        for candidate in [vendor / name, *sorted(vendor.glob(f"source-*/{name}"))]:
            if candidate.is_dir() and _matches_crate_manifest(candidate, name, version):
                return candidate
    raise FileNotFoundError(f"vendored crate directory not found for {crate_id} under {vendor}")


def prepare_offline_workspace(
    scratch: Path,
    workspace: Path,
    cargo_config_text: str,
    cargo_path: Path,
) -> tuple[Path, Path, dict[str, str]]:
    """Copies the workspace into scratch and seeds an offline CARGO_HOME."""
    ws = scratch / "ws"
    shutil.copytree(workspace, ws)
    for root_dir, _dir_names, file_names in os.walk(ws):
        os.chmod(root_dir, 0o755)
        for file_name in file_names:
            os.chmod(Path(root_dir) / file_name, 0o644)

    cargo_home = scratch / "cargo-home"
    cargo_home.mkdir()
    (cargo_home / "config.toml").write_text(cargo_config_text)
    # Seed the crates.io sparse-index config.json so cargo-bazel splice can
    # run cargo tree offline across all supported triples without network.
    for index_dir_name in (
        "index.crates.io-1949cf8c6b5b557f",
        "index.crates.io-6f17d22bba15001f",
    ):
        index_dir = cargo_home / "registry/index" / index_dir_name
        (index_dir / ".cache").mkdir(parents=True, exist_ok=True)
        config_json = '{"dl":"https://static.crates.io/crates","api":"https://crates.io"}\n'
        (index_dir / "config.json").write_text(config_json)
        (index_dir / ".cache/config.json").write_text(config_json)

    cargo_config_path = scratch / "cargo-config.toml"
    cargo_config_path.write_text(cargo_config_text)
    (ws / ".cargo").mkdir(exist_ok=True)
    (ws / ".cargo/config.toml").write_text(cargo_config_text)

    env = {
        "PATH": f"{cargo_path.parent}:{os.environ.get('PATH', '')}",
        "HOME": str(scratch),
        "CARGO_HOME": str(cargo_home),
        "CARGO_NET_OFFLINE": "true",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
    }
    return ws, cargo_config_path, env


def write_cargo_bazel_configs(
    scratch: Path,
    ws: Path,
    cargo_config_path: Path,
    repository_name: str,
    platforms: list[str],
    annotations: dict[str, dict],
) -> tuple[Path, Path]:
    """Writes cargo-bazel config.json and splicing.json manifests."""
    config_path = scratch / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "generate_binaries": False,
                "generate_build_scripts": True,
                "annotations": annotations,
                "supported_platform_triples": platforms,
                "rendering": {
                    "repository_name": repository_name,
                    "regen_command": "nix-build",
                    "generate_cargo_toml_env_vars": True,
                    "generate_rules_license_metadata": False,
                    "generate_target_compatible_with": True,
                    "incompatible_no_root_alias_targets": False,
                },
            },
            indent=2,
        )
        + "\n"
    )
    splicing_path = scratch / "splicing.json"
    splicing_path.write_text(
        json.dumps(
            {
                "cargo_config": str(cargo_config_path),
                "direct_packages": {},
                "manifests": {str(ws / "Cargo.toml"): "//:Cargo.toml"},
                "resolver_version": "2",
            },
            indent=2,
        )
        + "\n"
    )
    return config_path, splicing_path


def run_splice_and_generate(
    scratch: Path,
    ws: Path,
    cargo_config_path: Path,
    config_path: Path,
    splicing_path: Path,
    options: argparse.Namespace,
    env: dict[str, str],
) -> Path:
    """Runs `cargo-bazel splice` followed by `cargo-bazel generate`."""
    spliced_ws = scratch / "spliced-ws"
    spliced_ws.mkdir()
    spliced_out = scratch / "spliced"
    common = [
        "--config",
        str(config_path),
        "--splicing-manifest",
        str(splicing_path),
        "--cargo",
        str(options.cargo),
        "--rustc",
        str(options.rustc),
        "--nonhermetic-root-bazel-workspace-dir",
        str(ws),
    ]
    subprocess.run(
        [
            str(options.cargo_bazel),
            "splice",
            *common,
            "--workspace-dir",
            str(spliced_ws),
            "--output-dir",
            str(spliced_out),
            "--repository-name",
            options.repository_name,
            "--cargo-lockfile",
            str(ws / "Cargo.lock"),
        ],
        env=env,
        cwd=ws,
        check=True,
    )

    rendered = scratch / "rendered"
    subprocess.run(
        [
            str(options.cargo_bazel),
            "generate",
            *common,
            "--cargo-config",
            str(cargo_config_path),
            "--repin",
            "--metadata",
            str(spliced_out / "metadata.json"),
            "--cargo-lockfile",
            str(spliced_out / "Cargo.lock"),
            "--lockfile",
            str(scratch / "context.json"),
            "--repository-dir",
            str(rendered),
            "--paths-to-track",
            str(scratch / "paths.json"),
            "--warnings-output-path",
            str(scratch / "warnings.json"),
            "--hub-packages-output-path",
            str(scratch / "hub-packages.json"),
        ],
        env=env,
        cwd=ws,
        check=True,
    )
    return rendered


def materialize_repository(rendered: Path, options: argparse.Namespace) -> None:
    """Rewrites generated BUILD files, links vendored sources, and writes manifest."""
    out = options.output
    out.mkdir(parents=True, exist_ok=True)
    (out / "REPO.bazel").write_text("")

    root_build = rewrite_bazel_text(
        (rendered / "BUILD.bazel").read_text(),
        options.repository_name,
        license_domain=None,
    )
    (out / "BUILD.bazel").write_text(root_build)

    for helper in ("defs.bzl", "crates.bzl"):
        helper_src = rendered / helper
        if helper_src.is_file():
            helper_text = rewrite_bazel_text(
                helper_src.read_text(),
                options.repository_name,
                license_domain=None,
            )
            (out / helper).write_text(helper_text)

    crates_out = out / "crates"
    crates_out.mkdir(exist_ok=True)
    crate_entries: list[tuple[str, Path, str, str | None]] = []
    for build_file in sorted(rendered.glob("BUILD.*.bazel")):
        crate_id = build_file.name[len("BUILD.") : -len(".bazel")]
        source_dir = find_vendored_crate_dir(options.vendor, crate_id)
        # cargo-bazel replaces '+' build metadata with '-' in repository labels.
        crate_dir_name = crate_id.replace("+", "-")
        dest_dir = crates_out / crate_dir_name
        materialize_crate_sources(source_dir, dest_dir)
        rewritten = rewrite_bazel_text(
            build_file.read_text(),
            options.repository_name,
            license_domain=None,
        )
        license_expr: str | None = None
        manifest_path = source_dir / "Cargo.toml"
        if manifest_path.is_file():
            license_expr = tomllib.loads(manifest_path.read_text()).get("package", {}).get("license")
        crate_entries.append((crate_dir_name, dest_dir, rewritten, license_expr))

    if options.license_domain == "spdx":
        resolved_domains = resolve_spdx_crate_domains(
            {name: (lic, text) for name, _, text, lic in crate_entries}
        )
    else:
        resolved_domains = {name: options.license_domain for name, _, _, _ in crate_entries}

    crate_count = 0
    for crate_dir_name, dest_dir, rewritten, _ in crate_entries:
        final_build = rewrite_bazel_text(
            rewritten,
            options.repository_name,
            license_domain=resolved_domains[crate_dir_name],
        )
        (dest_dir / "BUILD.bazel").write_text(final_build)
        crate_count += 1

    (out / "aos-crates-manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "repository_name": options.repository_name,
                "license_domain": options.license_domain,
                "crate_count": crate_count,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--vendor", required=True, type=Path)
    parser.add_argument("--cargo-bazel", required=True, type=Path)
    parser.add_argument("--cargo", required=True, type=Path)
    parser.add_argument("--rustc", required=True, type=Path)
    parser.add_argument("--repository-name", default="aos_crates")
    parser.add_argument("--license-domain", default="apache-host")
    parser.add_argument("--platforms", required=True, help="JSON list of supported target triples")
    parser.add_argument("--annotations", default="{}", help="JSON object of cargo-bazel annotations")
    parser.add_argument("--output", required=True, type=Path)
    options = parser.parse_args()

    platforms = json.loads(options.platforms)
    annotations = {
        key: {"disable_pipelining": False, **value}
        for key, value in json.loads(options.annotations).items()
    }
    cargo_config_text = build_cargo_config(options.vendor)

    with tempfile.TemporaryDirectory() as scratch_str:
        scratch = Path(scratch_str)
        ws, cargo_config_path, env = prepare_offline_workspace(
            scratch, options.workspace, cargo_config_text, options.cargo
        )
        config_path, splicing_path = write_cargo_bazel_configs(
            scratch, ws, cargo_config_path, options.repository_name, platforms, annotations
        )
        rendered = run_splice_and_generate(
            scratch, ws, cargo_config_path, config_path, splicing_path, options, env
        )
        materialize_repository(rendered, options)


if __name__ == "__main__":
    main()
