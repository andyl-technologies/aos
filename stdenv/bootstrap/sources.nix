# stdenv/bootstrap/sources.nix — Centralized source definitions
#
# Single source of truth for all bootstrap package versions, URLs, and flat
# archive hashes (fetched at build time via builtin:fetchurl). Both
# TCC-compiled (stage 4) and GCC-compiled (stage 5) builds reference these
# entries, ensuring identical source versions throughout the bootstrap.
#
{
  bash = {
    version = "2.05b";
    url = "https://mirrors.kernel.org/gnu/bash/bash-2.05b.tar.gz";
    hash = "sha256-ugPUEpmMxUvQsPLWwyEAln0xNwmK/9wtMubnwRsWP+Q=";
  };

  gnumake = {
    version = "3.79.1";
    url = "https://mirrors.kernel.org/gnu/make/make-3.79.1.tar.gz";
    hash = "sha256-ZW5aD4X/+NEtTSRBQ/KWxbfFS1zQkPAgXvCOJtt2CqY=";
  };

  sed = {
    version = "4.0.9";
    url = "https://mirrors.kernel.org/gnu/sed/sed-4.0.9.tar.gz";
    hash = "sha256-w2WHR5QYf4RE5dIpmM1YiP+kfzbe9Ld1F6gI3sJ8BgA=";
  };

  grep = {
    version = "2.4";
    url = "https://mirrors.kernel.org/gnu/grep/grep-2.4.tar.gz";
    hash = "sha256-oyAyurNiCFCUZmVN8S9QdgDf4DE/7rvNIYwypwv3KhY=";
  };

  patch = {
    version = "2.5.9";
    url = "https://mirrors.kernel.org/gnu/patch/patch-2.5.9.tar.gz";
    hash = "sha256-7LXGRp1zK88B1uwa/p5k8WaMq6W/2xA8KNf1N7o824o=";
  };

  coreutils = {
    version = "5.0";
    url = "https://mirrors.kernel.org/gnu/coreutils/coreutils-5.0.tar.gz";
    hash = "sha256-wnznXj9iRV9PrPTz/VW8njh30KsdXAQmyU2haMw0mIM=";
  };

  diffutils = {
    version = "2.7";
    url = "https://mirrors.kernel.org/gnu/diffutils/diffutils-2.7.tar.gz";
    hash = "sha256-1fJInEBWoxUo462krazCPUmFMrCvGpgPL3YVgWKxOdY=";
  };

  gzip = {
    version = "1.2.4";
    url = "https://mirrors.kernel.org/gnu/gzip/gzip-1.2.4.tar.gz";
    hash = "sha256-HKQYGKI8nFnvHV4dAMDV6qIoXZMcD7BZY318DMAq2Wc=";
  };

  tar = {
    version = "1.12";
    url = "https://mirrors.kernel.org/gnu/tar/tar-1.12.tar.gz";
    hash = "sha256-xsN+iIsTbM76uQPFEUn0t71lnWnUrqISRfYQU6V6pgo=";
  };

  findutils = {
    version = "4.1";
    url = "https://mirrors.kernel.org/gnu/findutils/findutils-4.1.tar.gz";
    hash = "sha256-SH7MCmyMkGNKERWPNgl35c4KmmcBUC2my5alp+wUP6w=";
  };

  gawk = {
    version = "3.0.6";
    url = "https://mirrors.kernel.org/gnu/gawk/gawk-3.0.6.tar.gz";
    hash = "sha256-q/J24Qx7hxMy0HvytlITOidBlnfRVzgwl7vRU+WKi/w=";
  };

  binutils = {
    version = "2.20.1a";
    url = "https://mirrors.kernel.org/gnu/binutils/binutils-2.20.1a.tar.bz2";
    hash = "sha256-cdN8lkUTM8XAuEsXAWn9yxOLuyc5fcBigZBdlxfI7WQ=";
  };

  gcc = {
    version = "2.95.3";
    url = "https://mirrors.kernel.org/gnu/gcc/gcc-2.95.3/gcc-core-2.95.3.tar.gz";
    hash = "sha256-VoEe5gmQtGYNVMKmb14CU6SH4zDuU7SZ2KVliC/xbvc=";
  };

  glibc = {
    version = "2.2.5";
    url = "https://mirrors.kernel.org/gnu/glibc/glibc-2.2.5.tar.gz";
    hash = "sha256-WNyN9ZrtHk2dUO755MTAeJ+ig7UPegk5MtD0Z0JEhO4=";
    linuxthreads = {
      url = "https://mirrors.kernel.org/gnu/glibc/glibc-linuxthreads-2.2.5.tar.gz";
      hash = "sha256-wCeCTuZZOoOOCIO91L+L1FWz3PT/Cqd/6CRSgZ2IL0c=";
    };
  };

  linuxHeaders = {
    version = "4.14.336";
    url = "https://cdn.kernel.org/pub/linux/kernel/v4.x/linux-4.14.336.tar.xz";
    hash = "sha256-CCD9t5ccaXQzgIHBH78tyGmHBQHnvcrE0O1Yuh9Xthw=";
  };
}
