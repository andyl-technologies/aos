##! Python bindings for Linux seccomp filters.
{
  lib,
  mkPythonPackage,
  buildPackages,
  libseccomp,
}:
mkPythonPackage {
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  pname = "python-seccomp";
  smokeTest = lib.qualification.pythonScriptProbe {
    primary = {
      input = "A filter allowing calls by default with one getpid rule.";
      operation = "Compile and export the rule set through the Python binding.";
      expected = "The binding resolves getpid and produces a nonempty BPF program.";
      script = ''
        import seccomp
        import tempfile

        assert seccomp.resolve_syscall(seccomp.Arch.NATIVE, "getpid") >= 0
        rule_set = seccomp.SyscallFilter(defaction=seccomp.ALLOW)
        rule_set.add_rule(seccomp.ERRNO(1), "getpid")
        with tempfile.TemporaryFile() as output:
            rule_set.export_bpf(output)
            output.seek(0)
            program = output.read()
        assert len(program) >= 8 and len(program) % 8 == 0
        print("python-seccomp filter export passed")
      '';
      stdout = "python-seccomp filter export passed\n";
    };
    badInput = {
      input = "A rule naming a nonexistent syscall.";
      operation = "Add the rule to a filter.";
      expected = "The binding rejects the unknown syscall.";
      script = ''
        import seccomp

        rule_set = seccomp.SyscallFilter(defaction=seccomp.ALLOW)
        try:
            rule_set.add_rule(seccomp.ERRNO(1), "not_a_syscall")
        except RuntimeError:
            print("python-seccomp rejected unknown syscall")
            raise SystemExit(7)
        raise AssertionError("unknown syscall was accepted")
      '';
      stdout = "python-seccomp rejected unknown syscall\n";
      stderr = "";
    };
  };
  version = "=${libseccomp.version}";
  src = libseccomp.src;

  buildMode = "custom";
  extraBuildDeps = [buildPackages.cython];
  runtimeDeps = [libseccomp];

  phases = {
    pythonMajorMinor,
    sitePackages,
    python,
    buildPython,
  }: [
    {
      name = "unpack";
      script = ''
        tar xf "$src"
        cd libseccomp-${libseccomp.version}/src/python
      '';
    }
    {
      name = "build";
      script = ''
        # Generate C with the build interpreter, then compile against the target
        # Python headers and extension suffix without executing target Python.
        ${buildPackages.cython}/bin/cython -3 seccomp.pyx -o seccomp.c
        extension_suffix=$(${buildPython}/bin/python3 - <<'PYTHON'
        import glob
        import runpy
        paths = glob.glob("${python}/lib/python${pythonMajorMinor}/_sysconfigdata_*.py")
        if len(paths) != 1:
            raise RuntimeError("Expected exactly one target Python sysconfig module")
        print(runpy.run_path(paths[0])["build_time_vars"]["EXT_SUFFIX"])
        PYTHON
        )
        $CC -O2 -fPIC -shared -I${python}/include/python${pythonMajorMinor} \
          seccomp.c -lseccomp -o "seccomp$extension_suffix"
      '';
    }
    {
      name = "install";
      script = ''
        mkdir -p "$out/${sitePackages}" "$out/share/licenses/python-seccomp"
        cp seccomp*.so "$out/${sitePackages}/"
        cp ../../LICENSE "$out/share/licenses/python-seccomp/"
      '';
    }
  ];

  meta = {
    description = "Python bindings for libseccomp syscall filters";
    homepage = "https://github.com/seccomp/libseccomp";
    license = "LGPL-2.1-only";
  };
}
