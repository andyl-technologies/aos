##! Shared Linux-hosted Darwin build tool shims for OpenJDK derivations.
{
  installXattr = {
    buildTools,
    dest,
  }: ''
    {
      printf '#!%s/bin/python3\n' "${buildTools.python3}"
      cat ${./xattr.py}
    } > "${dest}"
    chmod +x "${dest}"
  '';

  installSetFile = {
    buildTools,
    dest,
  }: ''
    {
      printf '#!%s/bin/bash\n' "${buildTools.bash}"
      cat ${./setfile.sh}
    } > "${dest}"
    chmod +x "${dest}"
  '';

  installBuildClangWrappers = {
    buildTools,
    dir,
    cxxExtraFlag ? "",
  }: ''
    for compiler in clang clang++; do
      {
        printf '#!%s/bin/bash\n' "${buildTools.bash}"
        sed \
          -e "s|@bootstrapTools@|${buildTools.bootstrapTools}|g" \
          -e "s|@gcc@|${buildTools.gcc}|g" \
          -e "s|@llvm@|${buildTools.llvm}|g" \
          -e "s|@compiler@|$compiler|g" \
          -e "s|@cxxExtraFlag@|${cxxExtraFlag}|g" \
          ${./build-compiler-wrapper.sh}
      } > "${dir}/build-$compiler"
      chmod +x "${dir}/build-$compiler"
    done
  '';

  installNativeCxx = {
    buildTools,
    dest,
  }: ''
    {
      printf '#!%s/bin/bash\n' "${buildTools.bash}"
      sed -e "s|@nativeCxx@|${buildTools.cc}/bin/c++|g" \
        ${./native-cxx.sh}
    } > "${dest}"
    chmod +x "${dest}"
  '';

  patchMediaLib = ./patch-medialib.py;
}
