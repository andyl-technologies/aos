##! SPIR-V translator linked to the LLVM graphics backend set
{
  callPackage,
  mkCmakePackage,
  llvm-graphics,
}:
callPackage ./spirv-llvm-translator.nix {
  llvm = llvm-graphics;
  mkCmakePackage = attrs: mkCmakePackage (attrs // {pname = "spirv-llvm-translator-graphics";});
}
