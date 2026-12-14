##! Shared builder for compiled Perl XS (ExtUtils::MakeMaker) CPAN modules.
{
  lib,
  mkDerivation,
  buildPackages,
  perl,
  stdenv,
}: {
  pname,
  platformSupport,
  version,
  src,
  sourceRoot,
  module,
  extraBuildDeps ? [],
  checkDeps ? [],
  extraRuntimeDeps ? [],
  propagatedDeps ? [],
  patches ? [],
  postPatch ? "",
  preConfigure ? "",
  makefilePLArgs ? [],
  makeFlags ? [],
  doCheck ? true,
  postInstall ? "",
  description,
  homepage,
  license,
  smokeTest ? null,
}: let
  xsCross = import ./_perl-xs-cross-config.nix {
    inherit buildPackages lib perl stdenv;
  };
  runtimeClosure = [perl] ++ extraRuntimeDeps;
  runtimeClosureManifest = builtins.concatStringsSep "\n" (map builtins.toString runtimeClosure);
  makefilePLArgsStr = lib.optionalString (makefilePLArgs != []) (" " + builtins.concatStringsSep " " makefilePLArgs);
  makeFlagsStr = lib.optionalString (makeFlags != []) (" " + builtins.concatStringsSep " " makeFlags);
  checkPerl5Lib = builtins.concatStringsSep ":" (map (dep: "${dep}/lib/perl5") checkDeps);
  checkEnv = lib.optionalString (checkDeps != []) "PERL5LIB=\"${checkPerl5Lib}\" ";
  mkQualifiedDerivation = attrs:
    mkDerivation (attrs
      // lib.optionalAttrs (smokeTest != null) {inherit smokeTest;});
in
  mkQualifiedDerivation {
    inherit pname version src platformSupport propagatedDeps patches postPatch preConfigure;

    buildDeps =
      [buildPackages.gnumake xsCross.buildPerl]
      ++ extraBuildDeps
      ++ lib.optionals (!stdenv.isCross) checkDeps;
    runtimeDeps = runtimeClosure;

    phases =
      [
        {
          name = "unpack";
          script = ''
            tar xf "$src"
            cd ${sourceRoot}
          '';
        }
        {
          name = "configure";
          script = ''
            ${xsCross.setup}
            ${xsCross.buildPerl}/bin/perl Makefile.PL INSTALL_BASE="$out" CC="$CC" LD="$CC"${makefilePLArgsStr}
          '';
        }
        {
          name = "build";
          script = ''
            make -j"$NIX_BUILD_CORES"${makeFlagsStr}
          '';
        }
      ]
      ++ lib.optionals (doCheck && !stdenv.isCross) [
        {
          name = "check";
          script = ''
            ${checkEnv}make test${makeFlagsStr}
          '';
        }
      ]
      ++ [
        {
          name = "install";
          script = ''
            make install${makeFlagsStr}
            cp -a "$out"/lib/perl5/*-thread-multi*/. "$out/lib/perl5/"
            # MakeMaker stamps perllocal.pod with wall-clock time.
            rm -f "$out"/lib/perl5/perllocal.pod "$out"/lib/perl5/*-thread-multi*/perllocal.pod \
              "$out"/lib/perl5/*/*/perllocal.pod "$out"/lib/perl5/*/*/.packlist

            # The XS module does not retain the interpreter or non-linked runtime
            # dependencies automatically.
            mkdir -p "$out/nix-support"
            cat > "$out/nix-support/runtime-closure" <<'EOF'
            ${runtimeClosureManifest}
            EOF

            ${lib.optionalString (!stdenv.isCross) ''
              PERL5LIB="$out/lib/perl5" ${xsCross.buildPerl}/bin/perl -M${module} -e 1
            ''}
            ${postInstall}
          '';
        }
      ];

    meta = {
      inherit description homepage license;
    };
  }
