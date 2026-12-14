##! sudo — Delegated privilege execution and auditing
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  patch,
  linux-pam,
  audit,
  libselinux,
  openldap,
  cyrus-sasl,
  openssl,
  zlib,
  coreutils,
  service-management,
  aos-filesystem-provider,
}: let
  version = "1.9.17p2";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "sudo";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A sudoers policy granting root one explicit command.";
        operation = "Check the policy with visudo's noninteractive parser.";
        expected = "Visudo accepts the syntactically valid policy.";
        argv = ["@out@/sbin/visudo" "-c" "-f" "sudoers"];
        files = {
          sudoers = "root ALL=(ALL:ALL) /bin/true\n";
        };
      };
      badInput = {
        input = "A sudoers policy with an unterminated run-as group.";
        operation = "Check the malformed policy with visudo.";
        expected = "Visudo rejects the syntax error with a failure status.";
        argv = ["@out@/sbin/visudo" "-c" "-f" "sudoers"];
        files = {
          sudoers = "root ALL=(ALL: /bin/true\n";
        };
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://www.sudo.ws/dist/sudo-${version}.tar.gz"];
      hash = "sha256-SjihqzrbEZklftwqfEor1xRmXrYFsENohDsG2tos/Ps=";
    };

    buildDeps = [patch];
    runtimeDeps = [linux-pam audit libselinux openldap cyrus-sasl openssl zlib];
    propagatedDeps = [];
    module = ./_sudo;
    moduleDeps = [service-management aos-filesystem-provider linux-pam];
    dontDisableStatic = true;
    configureFlags = [
      "--with-env-editor"
      "--with-editor=/run/current-system/sw/bin/vi"
      "--with-rundir=/run/sudo"
      "--with-vardir=/var/db/sudo"
      "--with-logpath=/var/log/sudo.log"
      "--with-iologdir=/var/log/sudo-io"
      "--with-sendmail=/run/current-system/sw/bin/sendmail"
      "--with-pam"
      "--with-linux-audit"
      "--with-selinux"
      "--with-ldap"
      "--enable-zlib=system"
      "--enable-tmpfiles.d=no"
    ];
    installFlags = [
      "INSTALL_OWNER="
      "sudoers_uid=0"
      "sudoers_gid=0"
      ''sysconfdir="$out/etc"''
      ''rundir="$TMPDIR/run"''
      ''vardir="$TMPDIR/var"''
      "DESTDIR=/"
    ];

    postPatch = ''
      # Use the public ASN.1 length accessor for IP certificate names.
      patch -p1 < ${./sudo-openssl4.patch}

      # Privilege is assigned to a runtime wrapper by the system module.
      sed -i 's/04755/0755/g' src/Makefile.in plugins/sudoers/Makefile.in
    '';

    postConfigure = ''
      cat >> pathnames.h <<'EOF'
      #undef _PATH_MV
      #define _PATH_MV "${coreutils}/bin/mv"
      EOF

      # The sandbox's user namespace reports uid 0 but does not permit chown on
      # store outputs. Ownership is applied to runtime wrappers at activation.
      find . -name Makefile -exec sed -i 's/^INSTALL_OWNER =.*$/INSTALL_OWNER =/' {} +
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-sudo";
        tool = self;
        command = ''
          # The minimal guest must provide a valid policy before root's feature dump.
          printf 'root ALL=(ALL:ALL) ALL\n' > /etc/sudoers &&
          chmod 0440 /etc/sudoers &&
          sudo -V > /tmp/sudo-version &&
          cat /tmp/sudo-version &&
          grep -q 'Sudo version' /tmp/sudo-version &&
          grep -q 'PAM' /tmp/sudo-version &&
          grep -q 'SELinux' /tmp/sudo-version &&
          grep -F -- '--with-linux-audit' /tmp/sudo-version &&
          grep -F -- '--with-ldap' /tmp/sudo-version
        '';
      };
    };

    meta = {
      description = "Executes commands as another user under a configurable policy";
      homepage = "https://www.sudo.ws/";
      license = "Sudo AND BSD-2-Clause AND BSD-3-Clause AND Zlib";
      mainProgram = "sudo";
    };
  }
