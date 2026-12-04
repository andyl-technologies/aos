# lib/testing/module-enforcement/options.nix — Option constructor and type checks.
{lib}: let
  # --- mkEnableOption -------------------------------------------------
  enableExplicitlySet =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.foo.enable = lib.mkEnableOption "foo";
        })
        {config.foo.enable = true;}
      ];
      lib = lib;
    })
    .config
    .foo
    .enable;

  enableDefaultsFalse =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.bar.enable = lib.mkEnableOption "bar";
        })
      ];
      lib = lib;
    })
    .config
    .bar
    .enable;

  # --- mkPackageOption ------------------------------------------------
  fakePkgs = {
    coreutils = {
      type = "derivation";
      outPath = "/nix/store/abc-coreutils-1.0";
      drvPath = "/nix/store/abc-coreutils-1.0.drv";
      name = "coreutils";
    };
  };

  packageOptDefaultName =
    (lib.evalModules {
      modules = [
        ({
          lib,
          pkgs,
          ...
        }: {
          options.cu = lib.mkPackageOption pkgs "coreutils" {};
        })
      ];
      lib = lib;
      extraArgs = {pkgs = fakePkgs;};
    })
    .config
    .cu
    .name;

  # --- types.pathInStore ----------------------------------------------
  pathInStoreAccepts = lib.types.pathInStore.check "/nix/store/abc-foo-1.0/bin/foo";
  pathInStoreRejectsHost = !lib.types.pathInStore.check "/etc/passwd";
  pathInStoreRejectsRelative = !lib.types.pathInStore.check "not-a-path";
  pathInStoreRejectsNumber = !lib.types.pathInStore.check 42;

  # --- types.addCheck -------------------------------------------------
  #
  # The additional predicate applies to the final merged value. Cover
  # scalar, submodule, and list merges because each has distinct merge
  # behavior in the module engine.
  addCheckDeclaration = {lib, ...}: {
    options.checked = {
      scalar = lib.mkOption {
        type = lib.types.addCheck lib.types.int (value: value > 0);
      };
      record = lib.mkOption {
        type = lib.types.addCheck (lib.types.submodule {
          options = {
            lower = lib.mkOption {type = lib.types.int;};
            upper = lib.mkOption {type = lib.types.int;};
          };
        }) (value: value.lower < value.upper);
      };
      values = lib.mkOption {
        type =
          lib.types.addCheck (lib.types.listOf lib.types.int) (values:
            values == [1 2]);
      };
    };
  };
  addCheckEvaluation = modules:
    lib.evalModules {
      modules = [addCheckDeclaration] ++ modules;
      inherit lib;
    };
  validAddCheckEvaluation = addCheckEvaluation [
    {checked.scalar = 1;}
    {checked.record.lower = 1;}
    {checked.record.upper = 2;}
    {checked.values = [1];}
    {checked.values = [2];}
  ];
  addCheckScalarMerged = validAddCheckEvaluation.config.checked.scalar == 1;
  addCheckSubmoduleMerged =
    validAddCheckEvaluation.config.checked.record.lower
    == 1
    && validAddCheckEvaluation.config.checked.record.upper == 2;
  addCheckListMerged = validAddCheckEvaluation.config.checked.values == [1 2];
  addCheckScalarRejected =
    !(builtins.tryEval (addCheckEvaluation [{checked.scalar = 0;}]).config.checked.scalar).success;
  addCheckSubmoduleRejected =
    !(
      builtins.tryEval
      (addCheckEvaluation [
        {checked.record.lower = 2;}
        {checked.record.upper = 1;}
      ])
      .config
      .checked
      .record
    )
    .success;
  addCheckListRejected =
    !(
      builtins.tryEval
      (addCheckEvaluation [{checked.values = [1];}])
      .config
      .checked
      .values
    )
    .success;

  # --- types.uniqEnum (owned shared scalar) ---------------------------
  uniqEnumAgrees =
    (lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.p = lib.mkOption {type = lib.types.uniqEnum ["a" "b"];};
        })
        {config.p = "a";}
        {config.p = "a";}
      ];
      lib = lib;
    })
    .config
    .p
    == "a";
  uniqEnumRejectsConflict =
    !(builtins.tryEval (
      (lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.p = lib.mkOption {type = lib.types.uniqEnum ["a" "b"];};
          })
          {config.p = "a";}
          {config.p = "b";}
        ];
        lib = lib;
      })
      .config
      .p
    ))
    .success;

  # uniq must NOT bypass the element type's constraint: an out-of-set value is
  # rejected even with no conflict (the inner `enum` check fires via delegation).
  uniqEnumRejectsBadValue =
    !(builtins.tryEval (
      (lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.p = lib.mkOption {type = lib.types.uniqEnum ["a" "b"];};
          })
          {config.p = "z";}
        ];
        lib = lib;
      })
      .config
      .p
    ))
    .success;
in [
  {
    ok = enableExplicitlySet;
    message = "mkEnableOption explicit value";
  }
  {
    ok = enableDefaultsFalse == false;
    message = "mkEnableOption default";
  }
  {
    ok = packageOptDefaultName == "coreutils";
    message = "mkPackageOption default";
  }
  {
    ok = import ../type-addcheck.nix {inherit lib;};
    message = "additional type predicates validate merged, default, and nested values";
  }
  {
    ok = pathInStoreAccepts && pathInStoreRejectsHost && pathInStoreRejectsRelative && pathInStoreRejectsNumber;
    message = "pathInStore validation";
  }
  {
    ok =
      addCheckScalarMerged
      && addCheckSubmoduleMerged
      && addCheckListMerged
      && addCheckScalarRejected
      && addCheckSubmoduleRejected
      && addCheckListRejected;
    message = "addCheck validates merged scalar, submodule, and list values";
  }
  {
    ok = uniqEnumAgrees && uniqEnumRejectsConflict && uniqEnumRejectsBadValue;
    message = "uniqEnum semantics";
  }
]
