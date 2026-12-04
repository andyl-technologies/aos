"""Verify markdown links, anchors, and backticked repository paths in docs.

Checks every markdown document under ``docs/`` plus the top-level repository
guides (``README.md``, ``CONTRIBUTING.md``, ``SECURITY.md``, ``AGENTS.md``):

1. Every relative markdown link (inline ``[text](target)`` and reference
   ``[id]: target``) resolves to an existing file or directory inside the
   repository, and any ``#anchor`` fragment resolves to a heading or explicit
   HTML ``<a id=...>`` / ``<a name=...>`` anchor in the target markdown file.
2. Every backticked repository path starting with a top-level source prefix
   (``crates/``, ``pkgs/``, ``lib/``, ``modules/``, ``systems/``, ``tests/``,
   ``tools/``, ``stdenv/``, ``qualification/``, ``security/``, ``templates/``)
   resolves to an existing path in the repository, excluding template
   placeholders, build outputs, FHS/store ``lib/`` artifacts, crate-relative
   Rust integration tests, and a small explicit allowlist of hypothetical
   tutorial paths.
"""

import re
import sys
from pathlib import Path
from urllib.parse import unquote

TOP_LEVEL_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "AGENTS.md",
)

REPO_PREFIXES = (
    "crates/",
    "pkgs/",
    "lib/",
    "modules/",
    "systems/",
    "tests/",
    "tools/",
    "stdenv/",
    "qualification/",
    "security/",
    "templates/",
)

# Characters that indicate a command, placeholder, glob, or expression rather
# than a literal repository path.
NON_LITERAL_PATH_CHARS = frozenset(" \t<>*{}$[]()|=;?\"',")

# Paths explicitly documented as hypothetical tutorial examples, unpinned
# future baselines, or owned by a parallel PR.
ALLOWED_MISSING_PATHS = {
    (
        "docs/maintainers/source-build-quickstart.md",
        "systems/demo-server.nix",
    ),
    (
        "docs/maintainers/system-images.md",
        "systems/acme-server.nix",
    ),
    (
        "docs/users/aos/package-authoring.md",
        "pkgs/acme/acme-health-agent.nix",
    ),
    (
        "docs/engineering/crucible/campaigns/performance-and-validation.md",
        "tests/crucible/fixtures/campaign-performance-reference-baseline-v1.env",
    ),
    (
        "docs/engineering/crucible/campaigns/performance-baseline.md",
        "tests/crucible/fixtures/campaign-performance-reference-baseline-v1.env",
    ),
    # Updated by the Hub topology-cutover documentation PR.
    (
        "docs/engineering/hub/topology-cutover.md",
        "crates/cli/aos-cli/src/commands/hub_cutover_verify/",
    ),
}

FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$")
HTML_ANCHOR_RE = re.compile(r"""<a\s+[^>]*(?:id|name)=["']([^"']+)["']""")
INLINE_LINK_RE = re.compile(r"""\[[^\]]+\]\(([^)\s]+)(?:\s+"[^"]*")?\)""")
REF_DEF_RE = re.compile(r"""^\s*\[[^\]]+\]:\s*(\S+)""")
BACKTICK_SPAN_RE = re.compile(r"`([^`\n]+)`")


def github_slug(heading: str) -> str:
    """Compute the GitHub-compatible heading fragment slug."""
    s = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = s.strip().lower()
    out = [ch for ch in s if ch.isalnum() or ch in ("-", "_", " ")]
    return "".join(out).replace(" ", "-")


def strip_fences_preserving_lines(text: str) -> str:
    """Replace fenced code blocks with empty lines so line numbers stay exact."""
    out = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in text.splitlines():
        match = FENCE_RE.match(line)
        if match:
            token = match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = token[0]
                fence_len = len(token)
                out.append("")
                continue
            if (
                token[0] == fence_char
                and len(token) >= fence_len
                and line.strip() == token
            ):
                in_fence = False
                out.append("")
                continue
        out.append("" if in_fence else line)

    return "\n".join(out)


def mask_inline_code(text: str) -> str:
    """Mask inline code spans with placeholder characters, keeping newlines.

    Preserving length and newlines keeps link syntax inside code spans from
    being parsed as links while still allowing links whose label is inline
    code, such as ``[`foo`](bar.md)``.
    """
    result = []
    i = 0
    length = len(text)

    while i < length:
        if text[i] == "`":
            j = i
            while j < length and text[j] == "`":
                j += 1
            ticks = j - i
            end = text.find("`" * ticks, j)
            if end != -1:
                span = text[i : end + ticks]
                result.append("".join("\n" if ch == "\n" else "X" for ch in span))
                i = end + ticks
                continue
        result.append(text[i])
        i += 1

    return "".join(result)


def extract_anchors(path: Path) -> set[str]:
    """Return the set of valid lowercase fragment anchors in a markdown file."""
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    cleaned = strip_fences_preserving_lines(
        path.read_text(encoding="utf-8", errors="replace")
    )

    for line in cleaned.splitlines():
        heading_match = HEADING_RE.match(line)
        if heading_match:
            base = github_slug(heading_match.group(1))
            if base in counts:
                counts[base] += 1
                anchors.add(f"{base}-{counts[base]}")
            else:
                counts[base] = 0
                anchors.add(base)

        for anchor_id in HTML_ANCHOR_RE.findall(line):
            anchors.add(anchor_id)
            anchors.add(anchor_id.lower())

    return anchors


def is_ignored_non_repo_path(clean_path: str) -> bool:
    """Return True when a backticked path refers to a non-repo-root artifact."""
    # Cargo build outputs are generated at build time.
    if clean_path == "crates/target" or clean_path.startswith("crates/target/"):
        return True

    # Installed / store-output library paths under `$out/lib/` or `/usr/lib/`,
    # distinct from repository Nix library code under `lib/`.
    if clean_path.startswith(("lib/systemd/", "lib/qemu/")) or (
        clean_path.startswith("lib/") and clean_path.endswith(".so")
    ):
        return True

    # Crate-relative Rust integration tests (under `crates/.../tests/*.rs`),
    # distinct from top-level Nix tests under `tests/`.
    if clean_path.startswith("tests/") and (
        clean_path.endswith(".rs")
        or clean_path == "tests/support"
        or clean_path.startswith("tests/support/")
    ):
        return True

    return False


def check_target(
    root: Path,
    md_path: Path,
    rel_md: str,
    lineno: int,
    raw_target: str,
    anchor_cache: dict[Path, set[str]],
    errors: list[str],
) -> None:
    """Validate one markdown link destination and optional fragment anchor."""
    target = raw_target.strip()
    if target.startswith(("http://", "https://", "mailto:", "data:")):
        return
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]

    if "#" in target:
        file_part, anchor = target.split("#", 1)
    else:
        file_part, anchor = target, None

    file_part = unquote(file_part)
    if file_part == "":
        resolved = md_path.resolve()
    elif file_part.startswith("/"):
        resolved = (root / file_part.lstrip("/")).resolve()
    else:
        resolved = (md_path.parent / file_part).resolve()

    try:
        resolved.relative_to(root)
    except ValueError:
        errors.append(
            f"{rel_md}:{lineno}: link `{raw_target}` escapes repository root"
        )
        return

    if not resolved.exists():
        errors.append(f"{rel_md}:{lineno}: broken link `{raw_target}`")
        return

    if anchor:
        target_doc = resolved
        if target_doc.is_dir() and (target_doc / "README.md").exists():
            target_doc = target_doc / "README.md"
        if target_doc.is_file() and target_doc.suffix == ".md":
            if target_doc not in anchor_cache:
                anchor_cache[target_doc] = extract_anchors(target_doc)
            anchors = anchor_cache[target_doc]
            decoded_anchor = unquote(anchor)
            if (
                decoded_anchor not in anchors
                and decoded_anchor.lower() not in anchors
            ):
                errors.append(
                    f"{rel_md}:{lineno}: broken anchor `{raw_target}` "
                    f"(missing `#{decoded_anchor}` in "
                    f"`{target_doc.relative_to(root)}`)"
                )


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: _check-links-and-paths.py <repo-root>", file=sys.stderr)
        return 2

    root = Path(sys.argv[1]).resolve()
    md_files: list[Path] = []
    for name in TOP_LEVEL_DOCS:
        candidate = root / name
        if candidate.exists():
            md_files.append(candidate)
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        md_files.extend(sorted(docs_dir.rglob("*.md")))

    anchor_cache: dict[Path, set[str]] = {}
    errors: list[str] = []

    for md_path in md_files:
        rel_md = str(md_path.relative_to(root))
        raw_text = md_path.read_text(encoding="utf-8", errors="replace")
        cleaned = strip_fences_preserving_lines(raw_text)
        masked = mask_inline_code(cleaned)

        # Inline links (including links wrapping across lines in one paragraph).
        for match in INLINE_LINK_RE.finditer(masked):
            if "\n\n" in match.group(0):
                continue
            lineno = masked.count("\n", 0, match.start()) + 1
            check_target(
                root,
                md_path,
                rel_md,
                lineno,
                match.group(1),
                anchor_cache,
                errors,
            )

        # Reference-style link definitions (`[id]: target`).
        for lineno, line in enumerate(masked.splitlines(), 1):
            ref_match = REF_DEF_RE.match(line)
            if ref_match:
                check_target(
                    root,
                    md_path,
                    rel_md,
                    lineno,
                    ref_match.group(1),
                    anchor_cache,
                    errors,
                )

        # Backticked repository paths.
        for lineno, line in enumerate(cleaned.splitlines(), 1):
            for code_match in BACKTICK_SPAN_RE.finditer(line):
                token = code_match.group(1).strip()
                if not token.startswith(REPO_PREFIXES):
                    continue
                if "..." in token or any(
                    ch in NON_LITERAL_PATH_CHARS for ch in token
                ):
                    continue
                if (rel_md, token) in ALLOWED_MISSING_PATHS:
                    continue

                clean_path = re.sub(r"[:#].*$", "", token).rstrip("/")
                if not clean_path or is_ignored_non_repo_path(clean_path):
                    continue
                if (rel_md, clean_path) in ALLOWED_MISSING_PATHS:
                    continue

                if not (root / clean_path).exists():
                    errors.append(
                        f"{rel_md}:{lineno}: missing repository path `{token}`"
                    )

    if errors:
        print(
            f"FAIL: {len(errors)} documentation link or path error(s) found:",
            file=sys.stderr,
        )
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        return 1

    print(f"PASS: verified {len(md_files)} markdown files (links, anchors, and repo paths)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
