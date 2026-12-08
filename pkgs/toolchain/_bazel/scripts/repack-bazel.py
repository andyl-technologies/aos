"""Repackage a self-extracting ELF+zip Bazel binary after patchelf.

Patchelf changes the ELF portion's size, corrupting zip central-directory
offsets. This script splits, patches, and recombines the binary.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import zipfile


def main():
    bazel_path = sys.argv[1]
    interp = sys.argv[2]
    rpath = sys.argv[3]
    patchelf_bin = sys.argv[4]
    output_path = sys.argv[5]

    with open(bazel_path, "rb") as f:
        data = f.read()

    zf = zipfile.ZipFile(bazel_path, "r")
    first_offset = min(zi.header_offset for zi in zf.infolist())
    elf_prefix = data[:first_offset]

    flags = set(sys.argv[6:])
    patch_elf_prefix = "--no-patch-elf-prefix" not in flags

    # Optionally patch LD_PRELOAD string in ELF prefix (for bootstrap wrapper)
    if "--patch-ld-preload" in flags:
        elf_prefix = elf_prefix.replace(b"LD_PRELOAD", b"XX_PRELOAD")

    tmpdir = tempfile.mkdtemp()
    if patch_elf_prefix:
        # Write ELF prefix to temp file, patchelf it, read back.
        elf_tmp = os.path.join(tmpdir, "elf_prefix")
        with open(elf_tmp, "wb") as f:
            f.write(elf_prefix)
        os.chmod(elf_tmp, 0o755)
        subprocess.run(
            [patchelf_bin, "--set-interpreter", interp, "--set-rpath", rpath, elf_tmp],
            check=True,
        )
        with open(elf_tmp, "rb") as f:
            patched_prefix = f.read()
    else:
        patched_prefix = elf_prefix

    # Extract, patchelf ELF binaries in the zip payload
    extract_dir = os.path.join(tmpdir, "zip_contents")
    os.makedirs(extract_dir)
    zf.extractall(extract_dir)

    for name in os.listdir(extract_dir):
        fpath = os.path.join(extract_dir, name)
        if not os.path.isfile(fpath):
            continue
        with open(fpath, "rb") as f:
            magic = f.read(4)
        if magic != b"\x7fELF":
            continue
        try:
            result = subprocess.run(
                [patchelf_bin, "--print-interpreter", fpath],
                capture_output=True,
                text=True,
            )
            if "/lib64/ld-linux-x86-64.so.2" in result.stdout:
                os.chmod(fpath, 0o755)
                subprocess.run(
                    [patchelf_bin, "--set-interpreter", interp, "--set-rpath", rpath, fpath],
                    check=True,
                )
                print(f"Patched zip entry: {name}")
        except Exception as e:
            print(f"Skipping {name}: {e}")

    # Repackage directly after the ELF prefix. Bazel's embedded zip reader
    # expects central-directory offsets to be relative to the whole file, while
    # a separately generated payload zip would record offsets from byte 0 of the
    # payload and only work with zip readers that compensate for SFX prefixes.
    with open(output_path, "wb") as f:
        f.write(patched_prefix)
        new_zf = zipfile.ZipFile(f, "w")
        for zi in zf.infolist():
            fpath = os.path.join(extract_dir, zi.filename)
            if os.path.isfile(fpath):
                with open(fpath, "rb") as entry:
                    file_data = entry.read()
                new_zi = zipfile.ZipInfo(zi.filename, date_time=zi.date_time)
                new_zi.compress_type = zi.compress_type
                new_zi.external_attr = zi.external_attr
                new_zf.writestr(new_zi, file_data)
        new_zf.close()
    zf.close()

    # Python's zip writer can leave inherited/trailing bytes when writing after
    # an SFX prefix. Bazel's reader requires the EOCD comment to end exactly at
    # EOF, so trim anything after the declared EOCD end.
    with open(output_path, "r+b") as f:
        out_data = f.read()
        sig = b"PK\x05\x06"
        max_delta = 0xFFFF + 22
        start = max(0, len(out_data) - max_delta - 1024)
        for pos in range(len(out_data) - 22, start - 1, -1):
            if out_data[pos : pos + 4] != sig:
                continue
            comment_length = int.from_bytes(out_data[pos + 20 : pos + 22], "little")
            expected_end = pos + 22 + comment_length
            if expected_end <= len(out_data):
                f.truncate(expected_end)
                break

    os.chmod(output_path, 0o755)
    shutil.rmtree(tmpdir)
    print("Repackaged bazel binary")


if __name__ == "__main__":
    main()
