##! Package-owned build, host, and target constraint declarations.
##!
##! This module normalizes package facts only. Target selection and release
##! policy decide what those facts mean for a particular environment.
{
  lists,
  platform,
}: let
  constraintKeys = [
    "abi"
    "cpu"
    "features"
    "os"
  ];
  declarationKeys = [
    "build"
    "host"
    "role"
    "target"
  ];
  packageRoles = [
    "build-input"
    "public-package"
  ];

  invalid = context: message:
    throw "${context}: ${message}";
  normalizeStrings = context: values:
    if !builtins.isList values || !builtins.all builtins.isString values
    then invalid context "must be a list of strings"
    else if builtins.any (value: value == "") values
    then invalid context "must not contain empty strings"
    else if builtins.length (lists.unique values) != builtins.length values
    then invalid context "must not contain duplicates"
    else builtins.sort builtins.lessThan values;
  normalizeConstraintValue = context: value:
    normalizeStrings context (
      if builtins.isString value
      then [value]
      else value
    );
  normalizeConstraint = context: constraint: let
    keys =
      if builtins.isAttrs constraint
      then builtins.attrNames constraint
      else [];
    unknownKeys = builtins.filter (key: !(builtins.elem key constraintKeys)) keys;
  in
    if !builtins.isAttrs constraint
    then invalid context "must be an attribute set"
    else if unknownKeys != []
    then invalid context "has unknown fields ${builtins.toJSON unknownKeys}"
    else
      builtins.mapAttrs (
        key: value: normalizeConstraintValue "${context}.${key}" value
      )
      constraint;
  normalizeConstraints = context: constraints:
    if !builtins.isList constraints
    then invalid context "must be a list of constraint sets"
    else builtins.map (normalizeConstraint context) constraints;
  normalizeRole = context: role:
    if !builtins.isString role || !(builtins.elem role packageRoles)
    then invalid context "must be one of ${builtins.toJSON packageRoles}"
    else role;

  linuxBuild = [
    {
      abi = ["gnu"];
      os = ["linux"];
    }
  ];
  linuxHost = [
    {
      abi = ["gnu"];
      cpu = ["x86_64" "aarch64"];
      os = ["linux"];
    }
  ];
  darwinHost = [
    {
      abi = ["darwin"];
      cpu = ["x86_64" "aarch64"];
      os = ["darwin"];
    }
  ];
  linuxAndDarwinHost = linuxHost ++ darwinHost;
  linuxAndDarwinX86Host = [
    {
      abi = ["gnu"];
      cpu = ["x86_64"];
      os = ["linux"];
    }
    {
      abi = ["darwin"];
      cpu = ["x86_64"];
      os = ["darwin"];
    }
  ];
in rec {
  schema = "aos.package-platform-support/v1";

  normalize = context: declaration: let
    keys =
      if builtins.isAttrs declaration
      then builtins.attrNames declaration
      else [];
    unknownKeys = builtins.filter (key: !(builtins.elem key declarationKeys)) keys;
    missingKeys = builtins.filter (key: !(builtins.hasAttr key declaration)) declarationKeys;
  in
    if !builtins.isAttrs declaration
    then invalid context "must be an attribute set"
    else if unknownKeys != []
    then invalid context "has unknown fields ${builtins.toJSON unknownKeys}"
    else if missingKeys != []
    then invalid context "is missing fields ${builtins.toJSON missingKeys}"
    else {
      build = normalizeConstraints "${context}.build" declaration.build;
      host = normalizeConstraints "${context}.host" declaration.host;
      target = normalizeConstraints "${context}.target" declaration.target;
      role = normalizeRole "${context}.role" declaration.role;
    };

  # Common package-owned platform declarations reused across `pkgs/`.
  presets = {
    linuxPublic = {
      build = linuxBuild;
      host = linuxHost;
      target = [];
      role = "public-package";
    };
    linuxBuildInput = {
      build = linuxBuild;
      host = linuxHost;
      target = [];
      role = "build-input";
    };
    linuxToolchain = {
      build = linuxBuild;
      host = linuxHost;
      target = linuxHost;
      role = "public-package";
    };
    linuxAndDarwinPublic = {
      build = linuxBuild;
      host = linuxAndDarwinHost;
      target = [];
      role = "public-package";
    };
    linuxAndDarwinToolchain = {
      build = linuxBuild;
      host = linuxAndDarwinHost;
      target = linuxAndDarwinHost;
      role = "public-package";
    };
    linuxAndDarwinX86Toolchain = {
      build = linuxBuild;
      host = linuxAndDarwinX86Host;
      target = linuxAndDarwinX86Host;
      role = "public-package";
    };
    linuxAndDarwinPortablePublic = {
      build = [{os = ["linux" "darwin"];}];
      host = [{os = ["linux" "darwin"];}];
      target = [];
      role = "public-package";
    };
    linuxAndDarwinAnyCpuPublic = {
      build = linuxBuild;
      host = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
        {
          abi = ["darwin"];
          os = ["darwin"];
        }
      ];
      target = [];
      role = "public-package";
    };
    darwinPublic = {
      build = linuxBuild;
      host = darwinHost;
      target = [];
      role = "public-package";
    };
    anyHostPublic = {
      build = linuxBuild;
      host = [];
      target = [];
      role = "public-package";
    };
    linuxSystems = ["x86_64-linux" "aarch64-linux"];
    linuxX86Systems = ["x86_64-linux"];
    darwinSystems = ["x86_64-darwin" "aarch64-darwin"];
    linuxAndDarwinSystems = ["x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin"];
  };

  supports = platformIdentity: constraints: let
    normalized = normalizeConstraints "package platform constraints" constraints;
  in
    normalized
    == []
    || builtins.any (constraint: platform.satisfies platformIdentity constraint) normalized;
}
