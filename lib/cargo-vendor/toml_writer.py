"""Minimal stdlib-only TOML writer for Cargo vendoring manifests and configs.

Cargo only needs valid TOML, not formatting-preserving output. This module
serializes the dict structures returned by ``tomllib`` back to TOML, handling
strings, bools, ints, floats, datetimes (as their string repr), lists (as
inline arrays), nested tables (emitted as ``[a.b.c]`` section headers), and
arrays of tables (``[[a.b]]``).
"""

import re
from typing import Any

_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _toml_escape_string(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _toml_key(k: str) -> str:
    if _BARE_KEY_RE.match(k):
        return k
    return _toml_escape_string(k)


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, str):
        return _toml_escape_string(v)
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return (
            "{ "
            + ", ".join(f"{_toml_key(k)} = {_toml_value(val)}" for k, val in v.items())
            + " }"
        )
    # Fallback for datetimes etc. — tomllib returns datetime objects, but Cargo
    # manifests rarely contain them. Serialize as RFC3339 ISO repr.
    return _toml_escape_string(str(v))


def _is_table(v: Any) -> bool:
    return isinstance(v, dict)


def _array_of_tables(v: Any) -> bool:
    return isinstance(v, list) and len(v) > 0 and all(isinstance(x, dict) for x in v)


def _emit_table(buf: list[str], data: dict, header: list[str]) -> None:
    # Inline keys first (non-table values), then nested tables, then arrays of tables.
    inline_keys = []
    table_keys = []
    aot_keys = []
    for k, v in data.items():
        if _array_of_tables(v):
            aot_keys.append(k)
        elif _is_table(v):
            table_keys.append(k)
        else:
            inline_keys.append(k)

    if header and (inline_keys or not (table_keys or aot_keys)):
        buf.append(f"[{'.'.join(_toml_key(p) for p in header)}]")

    for k in inline_keys:
        buf.append(f"{_toml_key(k)} = {_toml_value(data[k])}")

    if inline_keys and (table_keys or aot_keys):
        buf.append("")

    for k in table_keys:
        if buf and buf[-1] != "":
            buf.append("")
        _emit_table(buf, data[k], header + [k])

    for k in aot_keys:
        for entry in data[k]:
            if buf and buf[-1] != "":
                buf.append("")
            buf.append(f"[[{'.'.join(_toml_key(p) for p in (header + [k]))}]]")
            # Emit entry contents; if entry has no inline keys but has nested
            # tables, the header above is enough.
            sub_header = header + [k]
            sub_inline = [
                (kk, vv)
                for kk, vv in entry.items()
                if not _is_table(vv) and not _array_of_tables(vv)
            ]
            sub_tables = [(kk, vv) for kk, vv in entry.items() if _is_table(vv)]
            sub_aots = [(kk, vv) for kk, vv in entry.items() if _array_of_tables(vv)]
            for kk, vv in sub_inline:
                buf.append(f"{_toml_key(kk)} = {_toml_value(vv)}")
            for kk, vv in sub_tables:
                if buf and buf[-1] != "":
                    buf.append("")
                _emit_table(buf, vv, sub_header + [kk])
            for kk, vv in sub_aots:
                for sub_entry in vv:
                    if buf and buf[-1] != "":
                        buf.append("")
                    buf.append(
                        f"[[{'.'.join(_toml_key(p) for p in (sub_header + [kk]))}]]"
                    )
                    _emit_table(buf, sub_entry, sub_header + [kk])


def toml_dumps(data: dict) -> str:
    """Serialize a tomllib-compatible dict into a TOML string."""
    buf: list[str] = []
    _emit_table(buf, data, [])
    if not buf or buf[-1] != "":
        buf.append("")
    return "\n".join(buf)


def toml_dump(data: dict, fp) -> None:
    """Write a tomllib-compatible dict as UTF-8 TOML bytes to a binary file."""
    fp.write(toml_dumps(data).encode("utf-8"))
