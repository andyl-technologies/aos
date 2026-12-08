"""Repackage a cross-built Darwin Bazel binary.

Darwin launchers cannot be executed or mutated with patchelf on Linux. Rebuild
only their appended ZIP payload, translating native build-tool paths to the
corresponding Darwin runtime paths. Nested JAR/ZIP payloads are rewritten
structurally so changing store-name lengths never corrupts central-directory
offsets.
"""

import io
import os
import sys
import zipfile


def main():
    input_path = sys.argv[1]
    output_path = sys.argv[2]
    raw_pairs = sys.argv[3:]
    if len(raw_pairs) % 2:
        raise SystemExit("cross Bazel rewrite requires old/new path pairs")

    replacements = [
        (raw_pairs[index].encode(), raw_pairs[index + 1].encode())
        for index in range(0, len(raw_pairs), 2)
        if raw_pairs[index] != raw_pairs[index + 1]
    ]

    def replace_plain(data):
        for old, new in replacements:
            data = data.replace(old, new)
        return data.replace(b"/build/", b"/aos__/")

    def rewrite_zip(data):
        source = io.BytesIO(data)
        try:
            archive = zipfile.ZipFile(source, "r")
            entries = archive.infolist()
        except zipfile.BadZipFile:
            return replace_plain(data)

        target = io.BytesIO()
        with archive, zipfile.ZipFile(target, "w") as rewritten:
            rewritten.comment = replace_plain(archive.comment)
            for entry in entries:
                payload = archive.read(entry.filename)
                # Some Java dependencies bundle Linux async-profiler variants
                # alongside their Darwin library. They are unusable on the
                # target host and must not leak ELF into a Darwin cache root.
                if payload.startswith(bytes.fromhex("7f454c46")):
                    continue
                if zipfile.is_zipfile(io.BytesIO(payload)):
                    payload = rewrite_zip(payload)
                else:
                    payload = replace_plain(payload)
                entry.filename = replace_plain(entry.filename.encode()).decode()
                entry.orig_filename = entry.filename
                entry.comment = replace_plain(entry.comment)
                entry.extra = replace_plain(entry.extra)
                rewritten.writestr(entry, payload)
        return target.getvalue()

    def assert_plain_clean(data, label):
        if data.startswith(bytes.fromhex("7f454c46")):
            raise SystemExit("ELF executable remains in cross Bazel payload " + label)
        for old, _new in replacements:
            if old in data:
                raise SystemExit(
                    "native build path remains in cross Bazel payload "
                    + label
                    + ": "
                    + old.decode(errors="replace")
                )
        if b"/build/" in data:
            raise SystemExit("ephemeral /build path remains in cross Bazel payload " + label)

    def assert_clean(data, label):
        source = io.BytesIO(data)
        if not zipfile.is_zipfile(source):
            assert_plain_clean(data, label)
            return
        with zipfile.ZipFile(source, "r") as archive:
            assert_plain_clean(archive.comment, label + ":comment")
            for entry in archive.infolist():
                entry_label = label + ":" + entry.filename
                assert_plain_clean(entry.filename.encode(), entry_label + ":filename")
                assert_plain_clean(entry.comment, entry_label + ":comment")
                assert_plain_clean(entry.extra, entry_label + ":extra")
                assert_clean(archive.read(entry.filename), label + ":" + entry.filename)

    with open(input_path, "rb") as source_file:
        bazel = source_file.read()

    with zipfile.ZipFile(io.BytesIO(bazel), "r") as archive:
        first_offset = min(entry.header_offset for entry in archive.infolist())
    macho_prefix = replace_plain(bazel[:first_offset])
    assert_clean(macho_prefix, "Mach-O prefix")

    payload = rewrite_zip(bazel)
    assert_clean(payload, "ZIP")

    with open(output_path, "wb") as output_file:
        output_file.write(macho_prefix)
        # A separately generated ZIP records offsets from byte zero. Re-emit
        # entries after the Mach-O prefix so Bazel's SFX reader sees absolute
        # offsets, matching the native repack path.
        with zipfile.ZipFile(io.BytesIO(payload), "r") as archive:
            with zipfile.ZipFile(output_file, "w") as rewritten:
                rewritten.comment = archive.comment
                for entry in archive.infolist():
                    rewritten.writestr(entry, archive.read(entry.filename))

    os.chmod(output_path, 0o755)
    print("Repackaged Darwin Bazel binary")


if __name__ == "__main__":
    main()
