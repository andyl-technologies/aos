##! Glycin base C library and introspection bindings.
{
  mkMesonPackage,
  callPackage,
  buildPackages,
  stdenv,
  lib,
  rust,
  gobject-introspection,
  fontconfig,
  libseccomp,
  bubblewrap,
  coreutils,
  util-linux,
}: let
  sources = callPackage ./_glycin-sources.nix {};
  glib = callPackage ./_image-glib.nix {};
  mkCargoBuildLinker = import ../build-support/_builders/_cargo-build-linker.nix;
  mkCrossIntrospection = import ../build-support/_builders/_cross-introspection.nix;
  rustTool =
    if stdenv.isCross
    then rust.passthru.buildTool
    else buildPackages.rust;
  probeScript = ''
    import ctypes
    import sys

    library = ctypes.CDLL("@out@/lib/libglycin-2.so.0")
    has_alpha = library.gly_memory_format_has_alpha
    has_alpha.argtypes = [ctypes.c_int]
    has_alpha.restype = ctypes.c_int

    is_premultiplied = library.gly_memory_format_is_premultiplied
    is_premultiplied.argtypes = [ctypes.c_int]
    is_premultiplied.restype = ctypes.c_int

    if sys.argv[1] == "primary":
        assert has_alpha(5) == 1
        assert has_alpha(7) == 0
        assert is_premultiplied(2) == 1
        assert is_premultiplied(5) == 0
        print("classified image memory formats")
    elif sys.argv[1] == "bad-input":
        assert has_alpha(999) == 0
        assert is_premultiplied(999) == 0
        print("rejected unknown memory format")
    else:
        raise ValueError("unknown qualification operation")
  '';
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libglycin";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "RGBA, premultiplied RGBA, and RGB memory-format values.";
        operation = "Classify alpha and premultiplication through the public C ABI.";
        expected = "The formats report their documented channel properties.";
        files."probe.py" = probeScript;
        argv = ["@python@" "probe.py" "primary"];
        stdout = "classified image memory formats\n";
        stderr = "";
      };
      badInput = {
        input = "An undefined memory-format value.";
        operation = "Classify the unsupported value through both C ABI functions.";
        expected = "Both functions return false without aborting the calling process.";
        files."probe.py" = probeScript;
        argv = ["@python@" "probe.py" "bad-input"];
        exitCode = 0;
        stdout = "rejected unknown memory format\n";
        stderr = "";
      };
    };
    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${sources.version}";
    inherit (sources) src;
    passthru.evidenceSources = [sources.src sources.cargoDeps];

    extraBuildDeps = [rustTool buildPackages.gobject-introspection buildPackages.vala];
    runtimeDeps = [glib fontconfig libseccomp bubblewrap coreutils util-linux];
    # These libraries appear in the installed glycin-2.pc contract.
    propagatedDeps = [glib util-linux fontconfig libseccomp];

    postUnpack = ''
      # Unknown C enum values must not abort across the Rust FFI boundary.
      patch --fuzz=0 -p1 < ${./libglycin-invalid-memory-format.patch}
      cp -R ${sources.cargoDeps} vendor
      chmod -R u+w vendor
      mkdir -p .cargo
      sed "s|@vendor@|$PWD/vendor|g" vendor/.cargo/config.toml > .cargo/config.toml
      # Bind sandbox helpers to the corresponding AOS runtime closure.
      # Update Cargo's per-file checksum after the reviewed source patch.
      ${buildPackages.python3}/bin/python3 - <<'PY'
      import hashlib
      import json
      from pathlib import Path

      crate = Path('vendor/source-registry-0/glycin-core-4.0.0')
      relative = 'src/sandbox.rs'
      source = crate / relative
      contents = source.read_text()
      assert 'Command::new("bwrap")' in contents
      assert 'PathBuf::from("/usr/bin/true")' in contents
      contents = contents.replace('Command::new("bwrap")', 'Command::new("${bubblewrap}/bin/bwrap")')
      contents = contents.replace('PathBuf::from("/usr/bin/true")', 'PathBuf::from("${coreutils}/bin/true")')
      # AOS libraries live in /nix/store; a source-build sandbox can lack
      # /usr entirely. Retain its read-only mount whenever it exists.
      usr_mount = '"--ro-bind",\n            "/usr",\n            "/usr",'
      assert usr_mount in contents
      contents = contents.replace(usr_mount, usr_mount.replace('"--ro-bind"', '"--ro-bind-try"'))
      source.write_text(contents)
      checksum = crate / '.cargo-checksum.json'
      manifest = json.loads(checksum.read_text())
      manifest['files'][relative] = hashlib.sha256(source.read_bytes()).hexdigest()
      checksum.write_text(json.dumps(manifest))
      PY
    '';

    preConfigure =
      ''
        export CARGO_NET_OFFLINE=true
        export CARGO_BUILD_JOBS="$NIX_BUILD_CORES"
        export PKG_CONFIG_PATH="${glib.dev}/lib/pkgconfig:$PKG_CONFIG_PATH"
        export LDFLAGS="-L${glib.dev}/lib $NIX_LDFLAGS ''${LDFLAGS:-}"
        export XDG_DATA_DIRS="${glib}/share:${buildPackages.gobject-introspection}/share:${buildPackages.vala}/share"
        export RUSTFLAGS="-C linker=$CC -L native=${glib.dev}/lib"
      ''
      + lib.optionalString stdenv.isCross (
        mkCargoBuildLinker {inherit lib stdenv buildPackages;}
        + ''
          # Rust executes on the builder with the target standard library.
          cat > rust-cross.ini <<EOF
          [binaries]
          rust = ['${rustTool}/bin/rustc', '--target=${stdenv.hostPlatform.config}']
          [properties]
          rust_target = '${stdenv.hostPlatform.config}'
          EOF
          mesonFlags="$mesonFlags --cross-file=$PWD/rust-cross.ini"
          export PKG_CONFIG_ALLOW_CROSS=1
        ''
        + mkCrossIntrospection {inherit buildPackages stdenv gobject-introspection;}
      );

    # Package the base ABI separately to break the loader/GDK dependency
    # cycle. Loaders, GTK bindings, and thumbnailer are separate components.
    mesonBuildType = null;
    mesonFlags = [
      "-Dlibglycin=true"
      "-Dintrospection=true"
      "-Dvapi=true"
      "-Dlibglycin-gtk4=false"
      "-Dglycin-loaders=false"
      "-Dglycin-thumbnailer=false"
    ];

    postInstall = ''
      mkdir -p "$out/share/licenses/libglycin"
      cp LICENSE* "$out/share/licenses/libglycin/"
      test -s "$out/share/gir-1.0/Gly-2.gir"
      test -s "$out/lib/girepository-1.0/Gly-2.typelib"
      test -s "$out/share/vala/vapi/glycin-2.vapi"
    '';

    meta = {
      description = "Glycin base C library and introspection bindings";
      homepage = "https://gitlab.gnome.org/GNOME/glycin";
      license = "MPL-2.0 OR LGPL-2.1-or-later";
    };
  }
