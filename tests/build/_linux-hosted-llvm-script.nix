##! Exercises installed Clang and its C++ runtimes inside the hosted-toolchain VM.
##! The caller provides hosted.c and invalid.c from its C compiler checks.
{
  llvm,
  glibc,
  gcc,
}:
''
  llvm=${llvm}
  libc=${glibc}
  libc_dev=${glibc.dev}
  libc_static=${glibc.static}
  gcc_prefix=${gcc}
''
+ builtins.readFile ./_linux-hosted-llvm.sh
