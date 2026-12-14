##! High-level qualification probe constructors built on the qualification schema.
{schema}: let
  inherit
    (schema.public)
    artifactPath
    artifactRoot
    harness
    literal
    packageProbe
    template
    text
    textArtifact
    workPath
    ;
  inherit
    (schema.internal)
    normalizeOperation
    normalizeStep
    packageOutput
    ;
in rec {
  commandProbe = {
    primary,
    badInput,
  }: let
    tokenPattern = "(@out@/[A-Za-z0-9._+/-]*[A-Za-z0-9._+-]|@output:[A-Za-z0-9._+-]+@/[A-Za-z0-9._+/-]*[A-Za-z0-9._+-]|@work@/[A-Za-z0-9._+/-]*[A-Za-z0-9._+-]|@python@|@rustc@|@perl@|@bash@|@cc@|@cxx@|@out@)";
    harnesses = {
      "@bash@" = "bash";
      "@cc@" = "c-compiler";
      "@cxx@" = "cxx-compiler";
      "@perl@" = "perl";
      "@python@" = "python";
      "@rustc@" = "rust-compiler";
    };
    fragmentFor = value:
      if builtins.isList value
      then fragmentFor (builtins.head value)
      else if builtins.hasAttr value harnesses
      then harness harnesses.${value}
      else if value == "@out@"
      then artifactRoot {}
      else let
        namedOutput = builtins.match "@output:([A-Za-z0-9._+-]+)@/(.+)" value;
        outputPath = builtins.match "@out@/(.+)" value;
        work = builtins.match "@work@/(.+)" value;
      in
        if namedOutput != null
        then
          artifactPath {
            artifact = packageOutput {output = builtins.elemAt namedOutput 0;};
            path = builtins.elemAt namedOutput 1;
          }
        else if outputPath != null
        then artifactPath {path = builtins.head outputPath;}
        else if work != null
        then workPath (builtins.head work)
        else literal value;
    stringTemplate = value:
      if value == ""
      then text ""
      else template (map fragmentFor (builtins.filter (part: part != "") (builtins.split tokenPattern value)));
    optionalExact = step: field:
      if !(builtins.hasAttr field step)
      then null
      else stringTemplate step.${field}.exact;
    commandStep = step:
      normalizeStep "command probe step" {
        argv = map stringTemplate step.argv;
        stdin =
          if step ? stdin
          then stringTemplate step.stdin
          else null;
        stdout = optionalExact step "stdout";
        stderr = optionalExact step "stderr";
        inherit (step) exit_code;
        timeout_seconds = step.timeout_seconds or null;
        observes_rejection = step.observes_rejection or false;
      };
    commandOperation = operation:
      normalizeOperation "command probe operation" {
        inherit (operation) input operation expected;
        files = builtins.mapAttrs (_: stringTemplate) operation.files;
        steps = map commandStep operation.steps;
        artifacts = map textArtifact operation.artifacts;
      };
  in
    packageProbe {
      primary = commandOperation primary;
      badInput = commandOperation badInput;
    };

  providerExecutableProbe = {
    name,
    entryPoint,
  }:
    commandProbe {
      primary = {
        input = "The installed provider executable.";
        operation = "Verify the package publishes its declared executable entry point.";
        expected = "The entry point is a regular executable file.";
        files = {};
        steps = [
          {
            argv = [
              "@python@"
              "-c"
              "import os\npath = '@out@/${entryPoint}'\nassert os.path.isfile(path) and os.access(path, os.X_OK)\nprint('${name} executable passed')\n"
            ];
            exit_code = 0;
            stdout.exact = "${name} executable passed\n";
            stderr.exact = "";
          }
        ];
        artifacts = [];
      };
      badInput = {
        input = "An unsupported qualification argument.";
        operation = "Invoke the provider with an unsupported argument.";
        expected = "The provider rejects the unsupported invocation.";
        files = {};
        steps = [
          {
            argv = [
              "@python@"
              "-c"
              "import subprocess, sys\nresult = subprocess.run(['@out@/${entryPoint}', '--aos-qualification-invalid'], capture_output=True)\nassert result.returncode != 0\nsys.stderr.write('${name} rejected invalid input\\n')\nraise SystemExit(7)\n"
            ];
            exit_code = 7;
            stdout.exact = "";
            stderr.exact = "${name} rejected invalid input\n";
            observes_rejection = true;
          }
        ];
        artifacts = [];
      };
    };

  # Concise single-step probe constructor for packages whose primary and
  # bad-input checks each run one command.
  singleCommandProbe = {
    primary,
    badInput,
  }: let
    optionalAttr = name: value:
      if value == null
      then {}
      else {${name} = value;};
    optionalExactAttr = name: value:
      if value == null
      then {}
      else {${name}.exact = value;};
    mkOperation = defaultExitCode: defaultReject: spec: {
      inherit (spec) input operation expected;
      files = spec.files or {};
      artifacts = spec.artifacts or [];
      steps = [
        (
          {
            inherit (spec) argv;
            exit_code = spec.exitCode or defaultExitCode;
          }
          // optionalAttr "stdin" (spec.stdin or null)
          // optionalExactAttr "stdout" (spec.stdout or null)
          // optionalExactAttr "stderr" (spec.stderr or null)
          // optionalAttr "timeout_seconds" (spec.timeoutSeconds or null)
          // (
            if spec.observesRejection or defaultReject
            then {observes_rejection = true;}
            else {}
          )
        )
      ];
    };
  in
    commandProbe {
      primary = mkOperation 0 false primary;
      badInput = mkOperation 1 true badInput;
    };

  # Probe constructor for packages verified with inline `@python@ -c` scripts.
  pythonScriptProbe = {
    primary,
    badInput,
  }:
    singleCommandProbe {
      primary = {
        inherit (primary) input operation expected;
        files = primary.files or {};
        artifacts = primary.artifacts or [];
        argv = ["@python@" "-c" primary.script];
        stdin = primary.stdin or null;
        stdout = primary.stdout or null;
        stderr = primary.stderr or "";
        timeoutSeconds = primary.timeoutSeconds or null;
      };
      badInput = {
        inherit (badInput) input operation expected;
        files = badInput.files or {};
        artifacts = badInput.artifacts or [];
        argv = ["@python@" "-c" badInput.script];
        exitCode = badInput.exitCode or 7;
        stdin = badInput.stdin or null;
        stdout = badInput.stdout or "";
        stderr = badInput.stderr or null;
        timeoutSeconds = badInput.timeoutSeconds or null;
      };
    };

  # Probe constructor for Perl modules verified with `probe.pl` scripts.
  perlScriptProbe = {
    primary,
    badInput,
  }:
    singleCommandProbe {
      primary = {
        inherit (primary) input operation expected;
        files = {"probe.pl" = primary.script;};
        argv = ["@perl@" "probe.pl"];
        stdout = primary.stdout or "";
        stderr = primary.stderr or "";
      };
      badInput = {
        inherit (badInput) input operation expected;
        files = {"probe.pl" = badInput.script;};
        argv = ["@perl@" "probe.pl"];
        exitCode = badInput.exitCode or 0;
        stdout = badInput.stdout or "";
        stderr = badInput.stderr or "";
      };
    };

  # Probe constructor for C and C++ libraries compiled and executed against
  # separate primary and bad-input source files.
  cCompileProbe = {
    compiler ? "@cc@",
    compileFlags ? [],
    compileStderr ? null,
    primary,
    badInput,
  }: let
    optionalAttr = name: value:
      if value == null
      then {}
      else {${name} = value;};
    optionalExactAttr = name: value:
      if value == null
      then {}
      else {${name}.exact = value;};
    defaultExt =
      if compiler == "@cxx@"
      then "cc"
      else "c";
    primarySource = primary.sourceFile or "primary.${defaultExt}";
    primaryOutput = primary.output or "primary-check";
    badInputSource = badInput.sourceFile or "bad-input.${defaultExt}";
    badInputOutput = badInput.output or "bad-input-check";
    compileStep = sourceFile: output:
      {
        argv = [compiler sourceFile] ++ compileFlags ++ ["-o" output];
        exit_code = 0;
        stdout.exact = "";
      }
      // optionalExactAttr "stderr" compileStderr;
  in
    commandProbe {
      primary = {
        inherit (primary) input operation expected;
        files = (primary.files or {}) // {${primarySource} = primary.source;};
        artifacts = primary.artifacts or [];
        steps = [
          (compileStep primarySource primaryOutput)
          (
            {
              argv = ["@work@/primary/${primaryOutput}"];
              exit_code = 0;
            }
            // optionalExactAttr "stdout" (primary.stdout or null)
            // optionalExactAttr "stderr" (primary.stderr or "")
            // optionalAttr "timeout_seconds" (primary.timeoutSeconds or null)
          )
        ];
      };
      badInput = {
        inherit (badInput) input operation expected;
        files = (badInput.files or {}) // {${badInputSource} = badInput.source;};
        artifacts = badInput.artifacts or [];
        steps = [
          (compileStep badInputSource badInputOutput)
          (
            {
              argv = ["@work@/bad-input/${badInputOutput}"];
              exit_code = badInput.exitCode or 7;
              observes_rejection = true;
            }
            // optionalExactAttr "stdout" (badInput.stdout or "")
            // optionalExactAttr "stderr" (badInput.stderr or null)
            // optionalAttr "timeout_seconds" (badInput.timeoutSeconds or null)
          )
        ];
      };
    };
}
