##! Open Darwin SDK surface used by the Linux-hosted cross toolchain.
##!
##! Zig maintains a redistributable aggregation of Apple open-source libc,
##! XNU, libdispatch, and related public headers together with a textual TAPI
##! description of libSystem.  Additional framework headers come directly from
##! Apple's open-source distributions.  This derivation installs only those
##! source/data inputs; it does not contain or extract an Xcode SDK.
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
}: let
  version = "0.16.0";
  sdkVersion = "15.0";
  coreFoundationRevision = "761b621da93a856a48995efc29ed11028c283306";
  systemConfigurationRevision = "585b7f2fca293f4642d21d15c5daf187f63c4796";
  ioKitUserRevision = "323ead896d04424f87184d8f6ff0cce811aab106";
  xnuRevision = "f6217f891ac0bb64f3d375211650a4c1ff8ca1ea";
  ioUsbFamilyRevision = "1398331b04a6bb9ea9b9f76248b8b584811ebcd0";
  ioStorageFamilyRevision = "7edb88fbae296fb7c8ce2f64e115e116e566d51c";
  darlingIoKitUserRevision = "534684e6748dffbd875c6cd1942477a52b66a077";
  securityRevision = "db15acbe6a7f257a859ad9a3bb86097bfe0679d9";
  objcRevision = "fb265098298302243cd7eeaa1f63f0ba7786dd9a";
  libcRevision = "71bbe350ab79eef58113991d817ccc6165061a64";
  libinfoRevision = "39b70c515baee5b609e7e91693edbd934b6845a1";
  libresolvRevision = "e48cd914edc1cb14f8289b8e2dfdaac360481cd2";
  bootstrapCmdsRevision = "c71d2d72f48995baaea76148f61002e5299841de";
  launchdRevision = "d448a1c8f70a61202f8705f94337f686b87c30c4";
  hfsRevision = "d1bac2f062e6e9c0dfcce302d9aacb10173d0eea";
  libnotifyRevision = "715d461778f6b93c821d99390a0078bd6f6d8c04";
  darlingMetalRevision = "ae20248dc144beab899e38752f5a530f28a0ea56";

  coreFoundationSrc = fetchurl {
    urls = [
      "https://github.com/swiftlang/swift-corelibs-foundation/archive/${coreFoundationRevision}.tar.gz"
    ];
    hash = "sha256-rGQN0aHe9XqQsG9lEw11XXLjr98VII781mlZ3E7RbMc=";
  };

  systemConfigurationSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/configd/archive/${systemConfigurationRevision}.tar.gz"
    ];
    hash = "sha256-o6vraL6Go4N1dq1sXg5agwfFOMmdmCW0mObpcYmnfT8=";
  };

  ioKitUserSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/IOKitUser/archive/${ioKitUserRevision}.tar.gz"
    ];
    hash = "sha256-Gg76WBI81dEDJ1pd+vLXXjoKVjhHXS17tXPdBL/zD8w=";
  };

  xnuSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/xnu/archive/${xnuRevision}.tar.gz"
    ];
    hash = "sha256-B2MUbStUWbBw2AKqupUmzq1/sNVdDVG6AGmBgDAVCxU=";
  };

  ioUsbFamilySrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/IOUSBFamily/archive/${ioUsbFamilyRevision}.tar.gz"
    ];
    hash = "sha256-tSgyOVFxykmfgkzhtegu3DLk9+Hr55l16PFqy3knWiI=";
  };

  ioStorageFamilySrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/IOStorageFamily/archive/${ioStorageFamilyRevision}.tar.gz"
    ];
    hash = "sha256-KiuFwzUBV+XpP5Rchym4uJFf9dwmooS+3Ikq9DUZ9BM=";
  };

  darlingIoKitUserSrc = fetchurl {
    urls = [
      "https://github.com/darlinghq/darling-iokituser/archive/${darlingIoKitUserRevision}.tar.gz"
    ];
    hash = "sha256-KTUQGg7W4wGr2aCTipF3Fjn+KBJgu+AdzFRIQB0zz3M=";
  };

  securitySrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/Security/archive/${securityRevision}.tar.gz"
    ];
    hash = "sha256-OQFd8WPEZSHROeg+yS+SFSf5Uv4WWeROGltFxqqkl9Y=";
  };

  objcSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/objc4/archive/${objcRevision}.tar.gz"
    ];
    hash = "sha256-+DFg3gllkBpI+lr+AiPV+xBDvpry/iwr2oBJCfidsvU=";
  };

  libcSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/Libc/archive/${libcRevision}.tar.gz"
    ];
    hash = "sha256-wjA85gC0Qm8yH6CWwDRvRknlQnnQK0BXor1uaCzlX7w=";
  };

  libinfoSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/Libinfo/archive/${libinfoRevision}.tar.gz"
    ];
    hash = "sha256-ATGH4traRQdY99JsxRmn2knOK3gG/VXzuaiCSL/Xp8c=";
  };

  libresolvSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/libresolv/archive/${libresolvRevision}.tar.gz"
    ];
    hash = "sha256-K7ghDWDtbetG3Ns5Hvsz2ylybXXY6tkDW4ZseAazMu0=";
  };

  bootstrapCmdsSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/bootstrap_cmds/archive/${bootstrapCmdsRevision}.tar.gz"
    ];
    hash = "sha256-SmxCzFs5b2jIQIU5WaKxnDoQDyOybC3EhbRBMTdEvAs=";
  };

  launchdSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/launchd/archive/${launchdRevision}.tar.gz"
    ];
    hash = "sha256-Ab6pH7z/1TD/HtRZJXOhE1kXRiYDEwq8Pmc/xaN7K54=";
  };

  hfsSrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/hfs/archive/${hfsRevision}.tar.gz"
    ];
    hash = "sha256-rkCBjserV45xh6t27BXUy6vlGFGQOYUr863j0kAWmnA=";
  };

  libnotifySrc = fetchurl {
    urls = [
      "https://github.com/apple-oss-distributions/Libnotify/archive/${libnotifyRevision}.tar.gz"
    ];
    hash = "sha256-3Y5oYWjcpcOLtnDDn00x8JLjfdbaOwMy9S4ywbjuMws=";
  };

  darlingMetalSrc = fetchurl {
    urls = [
      "https://github.com/darlinghq/darling-metal/archive/${darlingMetalRevision}.tar.gz"
    ];
    hash = "sha256-LPZdRfksAi3RY5sNAm3YTr4JPcMW5TuHtYOFCAv+vZQ=";
  };

  # Keep the framework payload out of the builder's argv: the SDK installer
  # is intentionally large and Linux limits each exec argument to 128 KiB.
  javaRuntimeSupportFragment = builtins.toFile "aos-java-runtime-support-sdk-fragment.sh" ''
    for header in \
      JavaRuntimeSupport.h \
      JRSAccessibility.h \
      JRSAppKitAWT.h \
      JRSDrag.h \
      JRSFont.h \
      JRSInputMethodController.h \
      JRSMenu.h \
      JRSUIControl.h \
      JRSUIHitTesting.h \
      JRSUIProperties.h \
      JRSUIScrollBars.h; do
      cp ${./darwin-sdk-java-runtime-support.h} \
        "$out/System/Library/Frameworks/JavaRuntimeSupport.framework/Headers/$header"
    done
    cp ${./darwin-sdk-java-runtime-support.tbd} \
      "$out/System/Library/Frameworks/JavaRuntimeSupport.framework/JavaRuntimeSupport.tbd"
    ln -s ../../JavaRuntimeSupport.tbd \
      "$out/System/Library/Frameworks/JavaRuntimeSupport.framework/Versions/A/JavaRuntimeSupport.tbd"
    ln -s JavaRuntimeSupport.tbd \
      "$out/System/Library/Frameworks/JavaRuntimeSupport.framework/Versions/A/JavaRuntimeSupport"
    ln -s ../../../../../../../JavaRuntimeSupport.framework/JavaRuntimeSupport.tbd \
      "$out/System/Library/Frameworks/JavaVM.framework/Versions/A/Frameworks/JavaRuntimeSupport.framework/Versions/A/JavaRuntimeSupport.tbd"
    ln -s JavaRuntimeSupport.tbd \
      "$out/System/Library/Frameworks/JavaVM.framework/Versions/A/Frameworks/JavaRuntimeSupport.framework/Versions/A/JavaRuntimeSupport"
  '';

  jdk25AudioFragment = builtins.toFile "aos-jdk25-audio-sdk-fragment.sh" ''
    # OpenJDK's macOS sound and MIDI backends consume these public C
    # framework ABIs. Install only the compile/link surface; the Darwin host
    # supplies each implementation at its canonical install name.
    cp ${./darwin-sdk-audio-midi.h} \
      "$out/System/Library/Frameworks/CoreAudio.framework/Headers/CoreAudioTypes.h"
    for header in CoreAudio AudioHardwareBase AudioHardware HostTime; do
      cp ${./darwin-sdk-coreaudio.h} \
        "$out/System/Library/Frameworks/CoreAudio.framework/Headers/$header.h"
    done
    for header in AudioToolbox AudioConverter; do
      cp ${./darwin-sdk-audiotoolbox.h} \
        "$out/System/Library/Frameworks/AudioToolbox.framework/Headers/$header.h"
    done
    for header in AudioUnit AUComponent AudioUnitProperties AudioOutputUnit; do
      cp ${./darwin-sdk-audiounit.h} \
        "$out/System/Library/Frameworks/AudioUnit.framework/Headers/$header.h"
    done
    for header in CoreMIDI MIDIServices; do
      cp ${./darwin-sdk-coremidi.h} \
        "$out/System/Library/Frameworks/CoreMIDI.framework/Headers/$header.h"
    done
    cp ${./darwin-sdk-coreaudio.tbd} \
      "$out/System/Library/Frameworks/CoreAudio.framework/CoreAudio.tbd"
    cp ${./darwin-sdk-audiotoolbox.tbd} \
      "$out/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox.tbd"
    cp ${./darwin-sdk-audiounit.tbd} \
      "$out/System/Library/Frameworks/AudioUnit.framework/AudioUnit.tbd"
    cp ${./darwin-sdk-coremidi.tbd} \
      "$out/System/Library/Frameworks/CoreMIDI.framework/CoreMIDI.tbd"
    for framework in CoreAudio AudioToolbox AudioUnit CoreMIDI; do
      ln -s "../../$framework.tbd" \
        "$out/System/Library/Frameworks/$framework.framework/Versions/A/$framework.tbd"
      ln -s "$framework.tbd" \
        "$out/System/Library/Frameworks/$framework.framework/Versions/A/$framework"
    done
  '';

  coreVideoFragment = ./darwin-sdk-corevideo-fragment.sh;
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "darwin-sdk";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The assembled Darwin C headers and text-based libSystem stub.";
        operation = "Inspect the public stdio declarations and parse the TAPI library document.";
        expected = "The SDK exports FILE declarations and an install-name for libSystem.";
        script = "import pathlib\nstdio = pathlib.Path(\"@out@/usr/include/stdio.h\").read_text(errors=\"replace\")\ntapi = pathlib.Path(\"@out@/usr/lib/libSystem.tbd\").read_text()\nassert \"FILE\" in stdio and \"printf\" in stdio\nassert \"install-name:\" in tapi and \"libSystem\" in tapi\nprint(\"darwin-sdk data passed\")\n";
        stdout = "darwin-sdk data passed\n";
      };
      badInput = {
        input = "A request for a framework header that the assembled SDK does not provide.";
        operation = "Resolve the nonexistent framework header beneath the SDK root.";
        expected = "The SDK lookup rejects the missing framework surface.";
        script = "import pathlib, sys\nif pathlib.Path(\"@out@/System/Library/Frameworks/AosMissing.framework/Headers/AosMissing.h\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"darwin-sdk rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "darwin-sdk rejected invalid input\n";
      };
    };

    inherit version;
    passBuildScriptAsFile = true;

    src = fetchurl {
      urls = [
        "https://ziglang.org/download/${version}/zig-${version}.tar.xz"
      ];
      hash = "sha256-QxhpWe3IfVx6G+e30qJe//0izlgHx6+ZBn+G+ZZBv98=";
    };

    buildDeps = [
      buildPackages.flex
      buildPackages.bison
    ];
    runtimeDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf "$src"
          tar xf ${coreFoundationSrc}
          tar xf ${systemConfigurationSrc}
          tar xf ${ioKitUserSrc}
          tar xf ${xnuSrc}
          tar xf ${ioUsbFamilySrc}
          tar xf ${ioStorageFamilySrc}
          tar xf ${darlingIoKitUserSrc}
          tar xf ${securitySrc}
          tar xf ${objcSrc}
          tar xf ${libcSrc}
          tar xf ${libinfoSrc}
          tar xf ${libresolvSrc}
          tar xf ${bootstrapCmdsSrc}
          tar xf ${launchdSrc}
          tar xf ${hfsSrc}
          tar xf ${libnotifySrc}
          tar xf ${darlingMetalSrc}
          cd "zig-${version}"
        '';
      }
      {
        name = "install";
        script = ''
          coreFoundationRoot="../swift-corelibs-foundation-${coreFoundationRevision}"
          systemConfigurationRoot="../configd-${systemConfigurationRevision}"
          ioKitUserRoot="../IOKitUser-${ioKitUserRevision}"
          xnuRoot="$PWD/../xnu-${xnuRevision}"
          ioUsbFamilyRoot="../IOUSBFamily-${ioUsbFamilyRevision}"
          ioStorageFamilyRoot="../IOStorageFamily-${ioStorageFamilyRevision}"
          darlingIoKitUserRoot="../darling-iokituser-${darlingIoKitUserRevision}"
          securityRoot="../Security-${securityRevision}"
          objcRoot="../objc4-${objcRevision}"
          libcRoot="../Libc-${libcRevision}"
          libinfoRoot="../Libinfo-${libinfoRevision}"
          libresolvRoot="../libresolv-${libresolvRevision}"
          bootstrapCmdsRoot="../bootstrap_cmds-${bootstrapCmdsRevision}"
          launchdRoot="../launchd-${launchdRevision}"
          hfsRoot="../hfs-${hfsRevision}"
          libnotifyRoot="../Libnotify-${libnotifyRevision}"
          darlingMetalRoot="../darling-metal-${darlingMetalRevision}"

          mkdir -p \
            "$out/usr/include/c++/v1" \
            "$out/usr/include/hfs" \
            "$out/usr/include/libunwind" \
            "$out/usr/include/objc" \
            "$out/usr/include/os" \
            "$out/usr/include/rpc" \
            "$out/usr/include/rpcsvc" \
            "$out/usr/include/servers" \
            "$out/usr/lib" \
            "$out/System/Library/Frameworks/Accelerate.framework/Headers" \
            "$out/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vImage.framework/Versions/A" \
            "$out/System/Library/Frameworks/ApplicationServices.framework/Headers" \
            "$out/System/Library/Frameworks/ApplicationServices.framework/Versions/A" \
            "$out/System/Library/Frameworks/AppKit.framework/Headers" \
            "$out/System/Library/Frameworks/AppKit.framework/Versions/C" \
            "$out/System/Library/Frameworks/AudioToolbox.framework/Headers" \
            "$out/System/Library/Frameworks/AudioToolbox.framework/Versions/A" \
            "$out/System/Library/Frameworks/AudioUnit.framework/Headers" \
            "$out/System/Library/Frameworks/AudioUnit.framework/Versions/A" \
            "$out/System/Library/Frameworks/Carbon.framework/Headers" \
            "$out/System/Library/Frameworks/Carbon.framework/Versions/A" \
            "$out/System/Library/Frameworks/CFNetwork.framework/Headers" \
            "$out/System/Library/Frameworks/CFNetwork.framework/Versions/A" \
            "$out/System/Library/Frameworks/Cocoa.framework/Headers" \
            "$out/System/Library/Frameworks/CoreFoundation.framework/Headers" \
            "$out/System/Library/Frameworks/CoreFoundation.framework/Versions/A" \
            "$out/System/Library/Frameworks/CoreAudio.framework/Headers" \
            "$out/System/Library/Frameworks/CoreAudio.framework/Versions/A" \
            "$out/System/Library/Frameworks/CoreGraphics.framework/Headers" \
            "$out/System/Library/Frameworks/CoreGraphics.framework/Versions/A" \
            "$out/System/Library/Frameworks/CoreMIDI.framework/Headers" \
            "$out/System/Library/Frameworks/CoreMIDI.framework/Versions/A" \
            "$out/System/Library/Frameworks/CoreServices.framework/Headers" \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A" \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/CarbonCore.framework/Versions/A" \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A" \
            "$out/System/Library/Frameworks/CoreText.framework/Headers" \
            "$out/System/Library/Frameworks/CoreText.framework/Versions/A" \
            "$out/System/Library/Frameworks/CoreVideo.framework/Headers" \
            "$out/System/Library/Frameworks/CoreVideo.framework/Versions/A" \
            "$out/System/Library/Frameworks/Foundation.framework/Headers" \
            "$out/System/Library/Frameworks/Foundation.framework/Versions/C" \
            "$out/System/Library/Frameworks/Hypervisor.framework/Headers" \
            "$out/System/Library/Frameworks/Hypervisor.framework/Versions/A" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/storage/ata" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/storage" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/audio" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/graphics" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/usb" \
            "$out/System/Library/Frameworks/OpenDirectory.framework/Versions/A" \
            "$out/System/Library/Frameworks/IOSurface.framework/Headers" \
            "$out/System/Library/Frameworks/IOSurface.framework/Versions/A" \
            "$out/System/Library/Frameworks/JavaRuntimeSupport.framework/Headers" \
            "$out/System/Library/Frameworks/JavaRuntimeSupport.framework/Versions/A" \
            "$out/System/Library/Frameworks/JavaVM.framework/Versions/A/Frameworks/JavaRuntimeSupport.framework/Versions/A" \
            "$out/System/Library/Frameworks/Metal.framework/Headers" \
            "$out/System/Library/Frameworks/Metal.framework/Versions/A" \
            "$out/System/Library/Frameworks/OpenGL.framework/Headers" \
            "$out/System/Library/Frameworks/OpenGL.framework/Versions/A" \
            "$out/System/Library/Frameworks/QuartzCore.framework/Headers" \
            "$out/System/Library/Frameworks/QuartzCore.framework/Versions/A" \
            "$out/System/Library/Frameworks/Security.framework/Headers" \
            "$out/System/Library/Frameworks/SystemConfiguration.framework/Headers" \
            "$out/share/licenses/darwin-sdk"

          cp -R lib/libc/include/any-darwin-any/. "$out/usr/include/"
          cp -R lib/libcxx/include/. "$out/usr/include/c++/v1/"
          cp -R lib/libcxxabi/include/. "$out/usr/include/c++/v1/"
          cp -R lib/libunwind/include/. "$out/usr/include/libunwind/"
          cp lib/libc/darwin/libSystem.tbd "$out/usr/lib/libSystem.tbd"
          sed -i '$i\  - targets: [ x86_64-macos, arm64-macos ]\n    symbols: [ _iconv, _iconv_close, _iconv_open ]' \
            "$out/usr/lib/libSystem.tbd"

          # Install the static public Darwin headers and TAPI link stubs from
          # the repository overlay before running per-framework post-processing.
          cp -a ${./_darwin-sdk/overlay}/. "$out/"
          chmod -R u+w "$out"

          . ${jdk25AudioFragment}

          # IcedTea's native font and indexed-image paths use the public
          # Accelerate umbrella for exactly two vImage operations.  Keep the
          # canonical nested-framework install name and reexport relationship;
          # these files declare ABI only and provide no implementation.
          cp ${./darwin-sdk-accelerate-jdk.h} \
            "$out/System/Library/Frameworks/Accelerate.framework/Headers/Accelerate.h"
          cp ${./darwin-sdk-accelerate.tbd} \
            "$out/System/Library/Frameworks/Accelerate.framework/Accelerate.tbd"
          cp ${./darwin-sdk-vimage.tbd} \
            "$out/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vImage.framework/Versions/A/vImage.tbd"
          ln -s ../../Accelerate.tbd \
            "$out/System/Library/Frameworks/Accelerate.framework/Versions/A/Accelerate.tbd"
          ln -s Accelerate.tbd \
            "$out/System/Library/Frameworks/Accelerate.framework/Versions/A/Accelerate"
          ln -s vImage.tbd \
            "$out/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vImage.framework/Versions/A/vImage"

          cp ${./darwin-sdk-coretext-jdk.h} \
            "$out/System/Library/Frameworks/CoreText.framework/Headers/CoreText.h"
          cp ${./darwin-sdk-coretext.tbd} \
            "$out/System/Library/Frameworks/CoreText.framework/CoreText.tbd"
          ln -s ../../CoreText.tbd \
            "$out/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText.tbd"
          ln -s CoreText.tbd \
            "$out/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText"
          # Darwin's Rust target specification and ordinary Autoconf clients
          # link iconv through its historical compatibility install name even
          # though the POSIX entry points are also exported by libSystem.
          # Publish that command-line SDK alias so `-liconv` records the same
          # dylib contract as Apple's SDK.
          cp ${./darwin-sdk-libiconv.tbd} "$out/usr/lib/libiconv.tbd"
          ln -s libiconv.tbd "$out/usr/lib/libiconv.2.tbd"
          # Apple's command-line sandbox API is a standalone system library,
          # not a libSystem re-export.  Nix and other Darwin-native tools use
          # it to retain the platform sandbox rather than weakening builds.
          # usr/include/sandbox.h is installed via the _darwin-sdk overlay.
          cp ${./darwin-sdk-libsandbox.tbd} "$out/usr/lib/libsandbox.tbd"
          ln -s libsandbox.tbd "$out/usr/lib/libsandbox.1.tbd"
          # Current Apple resolver headers bind the established public entry
          # points to their BIND 9 symbol names. Zig's older libSystem surface
          # describes only the unversioned aliases, so publish the matching
          # ABI exported by modern Darwin libSystem as well.
          sed -i '$i\  - targets: [ x86_64-macos, arm64-macos ]\n    symbols: [ _res_9_close, _res_9_dn_expand, _res_9_getservers, _res_9_init, _res_9_isourserver, _res_9_mkquery, _res_9_ndestroy, _res_9_ninit, _res_9_query, _res_9_querydomain, _res_9_search, _res_9_send, _res_9_sendsigned ]' \
            "$out/usr/lib/libSystem.tbd"
          cp "$xnuRoot/bsd/netinet/tcp_fsm.h" "$out/usr/include/netinet/"
          cp "$xnuRoot/bsd/netinet/tcp_timer.h" "$out/usr/include/netinet/"
          # OpenJDK's Darwin reachability implementation consumes the public
          # XNU ICMP wire layouts directly. Keep these headers byte-for-byte
          # from the pinned XNU source rather than recreating packet ABI.
          cp "$xnuRoot/bsd/netinet/ip_icmp.h" "$out/usr/include/netinet/"
          cp "$xnuRoot/bsd/netinet/icmp6.h" "$out/usr/include/netinet/"
          # OpenJDK's Darwin IPv6 interface enumeration uses the public XNU
          # in6_ifreq ioctl ABI. Install its exact public header closure from
          # the pinned XNU source rather than reconstructing kernel layouts.
          mkdir -p "$out/usr/include/netinet6"
          cp "$xnuRoot/bsd/netinet/in_var.h" "$out/usr/include/netinet/"
          cp "$xnuRoot/bsd/netinet6/in6_var.h" "$out/usr/include/netinet6/"
          cp "$xnuRoot/bsd/netinet6/scope6_var.h" "$out/usr/include/netinet6/"
          cp "$xnuRoot/bsd/sys/protosw.h" "$out/usr/include/sys/"
          cp "$xnuRoot/bsd/sys/kern_event.h" "$out/usr/include/sys/"
          cp "$xnuRoot/bsd/sys/sys_domain.h" "$out/usr/include/sys/"
          cp "$xnuRoot/bsd/net/if_arp.h" "$out/usr/include/net/"
          cp "$xnuRoot/bsd/net/bpf.h" "$out/usr/include/net/"
          cp "$xnuRoot/bsd/net/ethernet.h" "$out/usr/include/net/"
          cp "$xnuRoot/bsd/net/if_media.h" "$out/usr/include/net/"
          cp "$xnuRoot/bsd/sys/ptrace.h" "$out/usr/include/sys/"
          cp "$xnuRoot/bsd/sys/ttydev.h" "$out/usr/include/sys/"
          cp "$xnuRoot/bsd/sys/xattr.h" "$out/usr/include/sys/"
          # Ruby uses the public vnode type and filesystem tag declarations
          # when handling Darwin paths. Preserve their pinned XNU source ABI.
          cp "$xnuRoot/bsd/sys/vnode.h" "$out/usr/include/sys/"
          # XNU generates the installed syscall-number header from its
          # authoritative master table rather than checking it into source.
          # Run Apple's generator with the hermetic AOS shell and build tools.
          (
            cd "$xnuRoot/bsd/sys"
            "$CONFIG_SHELL" ../kern/makesyscalls.sh ../kern/syscalls.master header
            cp syscall.h "$out/usr/include/sys/"
          )
          cp "$libresolvRoot/resolv.h" "$out/usr/include/"
          cp "$libresolvRoot/dns.h" "$out/usr/include/"
          cp "$libresolvRoot/arpa/nameser.h" "$out/usr/include/arpa/"
          cp "$libcRoot/include/arpa/nameser_compat.h" "$out/usr/include/arpa/"
          cp "$libinfoRoot"/rpc.subproj/*.h "$out/usr/include/rpc/"
          # NIS remains part of Darwin's public Libinfo ABI and CPython 3.12
          # builds its corresponding standard-library module when yp_match is
          # available from libSystem. Install the matching canonical protocol
          # and client declarations from the same pinned Apple source.
          cp \
            "$libinfoRoot/nis.subproj/yp_prot.h" \
            "$libinfoRoot/nis.subproj/ypclnt.h" \
            "$out/usr/include/rpcsvc/"
          cp "$libcRoot/include/fstab.h" "$out/usr/include/"
          cp "$libcRoot/stdtime/FreeBSD/tzfile.h" "$out/usr/include/"
          # launchd publishes the userspace Mach bootstrap interface at the
          # traditional SDK path consumed by Kerberos KCM and other clients.
          cp "$launchdRoot/liblaunch/bootstrap.h" \
            "$out/usr/include/servers/bootstrap.h"
          cp "$hfsRoot/core/hfs_mount.h" "$out/usr/include/hfs/"
          cp "$libnotifyRoot/notify.h" "$out/usr/include/notify.h"
          cp "$xnuRoot/libkern/os/log.h" "$out/usr/include/os/"
          # XNU publishes the core log object surface, while the user-space
          # SDK additionally declares the enablement query used by signpost
          # clients. The matching libSystem export is supplied by Zig's
          # canonical TAPI input.
          sed -i '/^__END_DECLS$/i\
          OS_EXPORT OS_NOTHROW OS_WARN_RESULT\
          bool\
          os_log_type_enabled(os_log_t log, os_log_type_t type);\
          ' "$out/usr/include/os/log.h"
          # os/signpost.h is part of the public Darwin SDK (installed via the
          # _darwin-sdk overlay) providing canonical public types, reserved IDs,
          # and formatted event ABI required by V8.
          cp \
            "$libcRoot/include/readpassphrase.h" \
            "$libcRoot/include/utmp.h" \
            "$libcRoot/include/util.h" \
            "$out/usr/include/"
          # Apple's Libc build runs util.h through unifdef before installing
          # it.  Preserve the resulting legacy login-accounting declarations
          # that OpenSSH still uses instead of publishing the raw source-only
          # UNIFDEF_LEGACY_UTMP_APIS guards.
          sed -i \
            -e '/^#ifdef UNIFDEF_LEGACY_UTMP_APIS$/d' \
            -e '/^#endif \/\* UNIFDEF_LEGACY_UTMP_APIS \*\/$/d' \
            "$out/usr/include/util.h"
          cp \
            "$libinfoRoot/membership.subproj/membership.h" \
            "$libinfoRoot/membership.subproj/ntsid.h" \
            "$out/usr/include/"

          # Apple installs mach_vm.h after compiling the Mach Interface
          # Generator and running it over XNU's authoritative mach_vm.defs.
          # Reproduce that source pipeline with Linux-executed AOS build tools
          # instead of checking in a generated SDK artifact or using Xcode.
          migBuild="$PWD/aos-mig-build"
          mkdir -p "$migBuild"
          cp -R "$bootstrapCmdsRoot/migcom.tproj/." "$migBuild/"
          cp -R "$out/usr/include" "$migBuild/apple-headers"
          chmod -R u+w "$migBuild"
          (
            cd "$migBuild"
            ${buildPackages.flex}/bin/flex -o lexxer.c lexxer.l
            ${buildPackages.bison}/bin/bison -y -d parser.y

            # migcom is a native build tool, but its implementation consumes
            # Darwin's public types. Adapt only this private header copy to the
            # Linux C runtime that executes the generator.
            sed -i 's/[[:space:]]*__asm("_".*$//' apple-headers/sys/cdefs.h
            sed -i \
              -e 's/__stdinp/stdin/g' \
              -e 's/__stdoutp/stdout/g' \
              -e 's/__stderrp/stderr/g' \
              apple-headers/_stdio.h
            sed -i 's/__error/__errno_location/g' apple-headers/sys/errno.h
            sed -i 's|#include <ctype.h>|#include "aos-mig-ctype.h"|' string.c
            cat > aos-mig-ctype.h <<'EOF'
          #define islower(c) ((unsigned int)((c) - 'a') <= (unsigned int)('z' - 'a'))
          #define toupper(c) (islower(c) ? ((c) - 'a' + 'A') : (c))
          EOF

            buildCC=${buildPackages.stdenv.cc}/bin/cc
            runBuildCC() (
              unset AOS_HARDENING_ENABLE AOS_TARGET_ARCH AOS_TARGET_PLATFORM
              unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS
              unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH CPATH LIBRARY_PATH
              unset MACOSX_DEPLOYMENT_TARGET NIX_CFLAGS_COMPILE NIX_LDFLAGS SDKROOT
              exec "$buildCC" "$@"
            )
            compilerIncludes=$(runBuildCC -print-file-name=include)
            # bootstrap_cmds predates C23, where bool became a keyword and
            # conflicts with migcom's boolean_t parameter named bool.
            runBuildCC -std=gnu17 -nostdinc -I. -Iapple-headers -isystem "$compilerIncludes" \
              -Ulinux -U__linux -U__linux__ -D__APPLE__=1 -D__MACH__=1 \
              -D__private_extern__= -D__kernel_ptr_semantics= \
              -D__LITTLE_ENDIAN__=1 -DNDEBUG -DMIG_VERSION='"aos-mig"' \
              -o migcom \
              error.c global.c header.c lexxer.c mig.c y.tab.c \
              routine.c server.c statement.c string.c type.c user.c utils.c

            {
              printf '#line 1 "%s"\n' "$xnuRoot/osfmk/mach/mach_vm.defs"
              cat "$xnuRoot/osfmk/mach/mach_vm.defs"
            } > mach_vm.defs.c
            # Match Apple's userspace header mode. It gives the modern routine
            # its private compatibility name so mach_vm.h can be included
            # after mach.h's legacy vm_map interface.
            runBuildCC -E -x c \
              -D__MACH30__ \
              -DLIBSYSCALL_INTERFACE=1 \
              -I "$xnuRoot/osfmk" \
              -I "$xnuRoot" \
              mach_vm.defs.c \
              | ./migcom \
                  -header "$out/usr/include/mach/mach_vm.h" \
                  -user /dev/null \
                  -server /dev/null
            test -s "$out/usr/include/mach/mach_vm.h"
          )

          # Newer Apple open-source framework headers describe bridgeOS API
          # availability, while Zig's open SDK snapshot omits that platform's
          # public macro mappings.  Preserve the annotations by teaching the
          # common availability header about the Clang-supported platform.
          sed -i '/__API_AVAILABLE_PLATFORM_driverkit/i\
          #define __API_AVAILABLE_PLATFORM_bridgeos(x) bridgeos,introduced=x\
          #define __API_DEPRECATED_PLATFORM_bridgeos(x,y) bridgeos,introduced=x,deprecated=y\
          #define __API_OBSOLETED_PLATFORM_bridgeos(x,y,z) bridgeos,introduced=x,deprecated=y,obsoleted=z\
          #define __API_UNAVAILABLE_PLATFORM_bridgeos bridgeos,unavailable' \
            "$out/usr/include/AvailabilityInternal.h"

          # Zig's source aggregation ships only MinimalDisplayName, but Clang
          # requires Version, MaximumDeploymentTarget, and either a recognized
          # CanonicalName or SupportedTargets.  Describe the open SDK surface
          # explicitly so availability and deployment checks remain enabled.
          cat > "$out/SDKSettings.json" <<'EOF'
          {
            "CanonicalName": "macosx${sdkVersion}",
            "MaximumDeploymentTarget": "${sdkVersion}",
            "MinimalDisplayName": "macOS ${sdkVersion}",
            "Version": "${sdkVersion}"
          }
          EOF
          cp LICENSE "$out/share/licenses/darwin-sdk/Zig-LICENSE"
          cp lib/libcxx/LICENSE.TXT "$out/share/licenses/darwin-sdk/libcxx-LICENSE"
          cp lib/libcxxabi/LICENSE.TXT "$out/share/licenses/darwin-sdk/libcxxabi-LICENSE"
          cp lib/libunwind/LICENSE.TXT "$out/share/licenses/darwin-sdk/libunwind-LICENSE"

          # Foundation and configd publish the framework headers needed by
          # command-line runtimes such as CPython.  Install the open-source
          # surfaces in the standard SDK layout so Clang's -isysroot framework
          # lookup finds them without host SDK paths.
          cp -R \
            "$coreFoundationRoot/Sources/CoreFoundation/include/." \
            "$out/System/Library/Frameworks/CoreFoundation.framework/Headers/"
          # CFPriv.h is included by public framework headers even for C90
          # consumers. The C99 `restrict` keyword is invalid there, while
          # Clang accepts the equivalent __restrict__ extension in every mode.
          sed -i 's/#define _CF_RESTRICT restrict/#define _CF_RESTRICT __restrict__/' \
            "$out/System/Library/Frameworks/CoreFoundation.framework/Headers/CFPriv.h"
          test "$(grep -Fc '#define _CF_RESTRICT __restrict__' \
            "$out/System/Library/Frameworks/CoreFoundation.framework/Headers/CFPriv.h")" -eq 2
          # swift-corelibs-foundation defaults to its Linux Swift runtime ABI.
          # Darwin framework consumers use the system CoreFoundation ABI and
          # its compiler-emitted constant-string class reference instead.
          sed -i \
            's/#define DEPLOYMENT_RUNTIME_SWIFT 1/#define DEPLOYMENT_RUNTIME_SWIFT 0/' \
            "$out/System/Library/Frameworks/CoreFoundation.framework/Headers/CFAvailability.h"
          cp \
            "$systemConfigurationRoot/SystemConfiguration.fproj/SCDynamicStore.h" \
            "$systemConfigurationRoot/SystemConfiguration.fproj/SCDynamicStoreCopySpecific.h" \
            "$systemConfigurationRoot/SystemConfiguration.fproj/SCNetwork.h" \
            "$systemConfigurationRoot/SystemConfiguration.fproj/SCNetworkConfiguration.h" \
            "$systemConfigurationRoot/SystemConfiguration.fproj/SCNetworkReachability.h" \
            "$systemConfigurationRoot/SystemConfiguration.fproj/SCSchemaDefinitions.h" \
            "$out/System/Library/Frameworks/SystemConfiguration.framework/Headers/"
          cp "$coreFoundationRoot/LICENSE" \
            "$out/share/licenses/darwin-sdk/CoreFoundation-LICENSE"
          cp "$systemConfigurationRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/SystemConfiguration-LICENSE"

          # IOKitUser and XNU publish the user-space framework API while the
          # USB and storage families publish their framework subdirectories.
          # Install only public headers needed by command-line consumers; the
          # kernel-private source trees are not part of this SDK surface.
          cp \
            "$ioKitUserRoot/IOCFBundle.h" \
            "$ioKitUserRoot/IOCFPlugIn.h" \
            "$ioKitUserRoot/IOKitLib.h" \
            "$xnuRoot/iokit/IOKit/IOBSD.h" \
            "$xnuRoot/iokit/IOKit/IOKitKeys.h" \
            "$xnuRoot/iokit/IOKit/IOMapTypes.h" \
            "$xnuRoot/iokit/IOKit/IOReturn.h" \
            "$xnuRoot/iokit/IOKit/IOTypes.h" \
            "$xnuRoot/iokit/IOKit/OSMessageNotification.h" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/"
          # Current Darwin IOKit umbrellas expose the public host-information
          # MIG calls used by clients such as Dawn.  The pinned open-source
          # IOKitLib header predates that transitive declaration.
          sed -i '/#include <mach\/mach_init.h>/a #include <mach/mach_host.h>' \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/IOKitLib.h"
          cp ${./darwin-sdk-ioaudio-types.h} \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/audio/IOAudioTypes.h"
          cp ${./darwin-sdk-iographics-types.h} \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/graphics/IOGraphicsTypes.h"
          cp "$xnuRoot/bsd/sys/disk.h" "$out/usr/include/sys/disk.h"
          cp \
            "$ioUsbFamilyRoot/IOUSBFamily/Headers/USB.h" \
            "$ioUsbFamilyRoot/IOUSBFamily/Headers/IOUSBLib.h" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/usb/"
          cp \
            "$darlingIoKitUserRoot/darling/include/IOKit/usb/AppleUSBDefinitions.h" \
            "$darlingIoKitUserRoot/darling/include/IOKit/usb/IOUSBHostFamilyDefinitions.h" \
            "$darlingIoKitUserRoot/darling/include/IOKit/usb/USB.h" \
            "$darlingIoKitUserRoot/darling/include/IOKit/usb/USBSpec.h" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/usb/"
          cp \
            "$ioStorageFamilyRoot/IOBlockStorageDevice.h" \
            "$ioStorageFamilyRoot/IOMedia.h" \
            "$ioStorageFamilyRoot/IOMediaBSDClient.h" \
            "$ioStorageFamilyRoot/IOStorage.h" \
            "$ioStorageFamilyRoot/IOStorageControllerCharacteristics.h" \
            "$ioStorageFamilyRoot/IOStorageDeviceCharacteristics.h" \
            "$ioStorageFamilyRoot/IOStorageProtocolCharacteristics.h" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/storage/"
          cp \
            "$darlingIoKitUserRoot/darling/include/IOKit/storage/IOCDMedia.h" \
            "$darlingIoKitUserRoot/darling/include/IOKit/storage/IODVDMedia.h" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/storage/"
          cp \
            "$darlingIoKitUserRoot/darling/include/IOKit/storage/ata/ATASMARTLib.h" \
            "$darlingIoKitUserRoot/darling/include/IOKit/storage/ata/IOATAStorageDefines.h" \
            "$out/System/Library/Frameworks/IOKit.framework/Headers/storage/ata/"
          cp "$ioKitUserRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/IOKitUser-LICENSE"
          cp "$xnuRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/XNU-LICENSE"
          cp "$ioUsbFamilyRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/IOUSBFamily-LICENSE"
          cp "$ioStorageFamilyRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/IOStorageFamily-LICENSE"
          cp "$darlingIoKitUserRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/Darling-IOKitUser-LICENSE"

          # Publish the command-line Security APIs used by entitlement clients
          # and libgit2's Darwin TLS transport. The complete upstream umbrella
          # also imports private keychain and CDSA headers, so describe the
          # documented SecTask, SecureTransport, certificate, and trust subset
          # directly from their canonical public declarations.
          cp "$securityRoot/OSX/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/Security-LICENSE"

          # Install Apple's public Objective-C runtime headers.  Darwin hosts
          # provide the implementation in libobjc; cross builds need only the
          # public compile surface and a target-library ABI description.
          cp \
            "$objcRoot/runtime/message.h" \
            "$objcRoot/runtime/NSObject.h" \
            "$objcRoot/runtime/NSObjCRuntime.h" \
            "$objcRoot/runtime/objc-api.h" \
            "$objcRoot/runtime/objc-auto.h" \
            "$objcRoot/runtime/objc-exception.h" \
            "$objcRoot/runtime/objc-sync.h" \
            "$objcRoot/runtime/objc.h" \
            "$objcRoot/runtime/runtime.h" \
            "$out/usr/include/objc/"
          cp "$objcRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/ObjectiveC-LICENSE"
          cp "$libcRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/Libc-LICENSE"
          cp "$libinfoRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/Libinfo-LICENSE"
          cp "$libresolvRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/libresolv-LICENSE"
          cp "$bootstrapCmdsRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/bootstrap_cmds-LICENSE"
          cp "$hfsRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/hfs-LICENSE"
          cp "$libnotifyRoot/APPLE_LICENSE" \
            "$out/share/licenses/darwin-sdk/Libnotify-LICENSE"


          # Apple's public AuthSession surface used by OpenJDK to distinguish
          # headless security sessions from WindowServer-capable sessions.
          cp ${./darwin-sdk-auth-session.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/AuthSession.h"

          cp ${./darwin-sdk-secure-transport.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/SecureTransport.h"
          cp "$securityRoot/header_symlinks/Security/CipherSuite.h" \
            "$out/System/Library/Frameworks/Security.framework/Headers/CipherSuite.h"

          cp ${./darwin-sdk-sec-keychain.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/SecKeychain.h"
          cp ${./darwin-sdk-sec-identity.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/SecIdentity.h"
          cp ${./darwin-sdk-sec-key.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/SecKey.h"
          cp ${./darwin-sdk-sec-identity-search.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/SecIdentitySearch.h"
          cp ${./darwin-sdk-sec-policy-search.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/SecPolicySearch.h"

          # Apple's pinned public import/export ABI used by the macOS
          # KeychainStore implementation in OpenJDK 8.
          cp ${./darwin-sdk-cssmtype.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/cssmtype.h"
          cp ${./darwin-sdk-cssmapple.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/cssmapple.h"
          cp ${./darwin-sdk-oidsalg.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/oidsalg.h"
          cp ${./darwin-sdk-sec-access.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/SecAccess.h"
          cp ${./darwin-sdk-sec-import-export.h} \
            "$out/System/Library/Frameworks/Security.framework/Headers/SecImportExport.h"

          sed -i \
            '/_CFArrayGetCount/r ${./darwin-sdk-corefoundation-jdk25.tbd-exports}' \
            "$out/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation.tbd"
          # Reexported framework install names include their versioned binary
          # path. ld64.lld resolves that path directly when following a TBD
          # reexport, so retain the canonical framework layout around the
          # release stub in addition to its top-level SDK lookup name.
          ln -s ../../CoreFoundation.tbd \
            "$out/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation.tbd"
          ln -s CoreFoundation.tbd \
            "$out/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"

          # CoreServices is a compatibility umbrella on current Darwin. Curl
          # uses it for proxy integration, while Git and Rust filesystem
          # clients consume its public FSEvents API. Publish both the umbrella
          # header and the real install name so those platform features remain
          # enabled without importing a binary framework from the build host.
          cp ${./darwin-sdk-core-services.h} \
            "$out/System/Library/Frameworks/CoreServices.framework/Headers/CoreServices.h"
          cp ${./darwin-sdk-core-services-jdk.h} \
            "$out/System/Library/Frameworks/CoreServices.framework/Headers/JDKSurface.h"
          cp ${./darwin-sdk-core-services.tbd} \
            "$out/System/Library/Frameworks/CoreServices.framework/CoreServices.tbd"
          ln -s ../../CoreServices.tbd \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices.tbd"
          ln -s CoreServices.tbd \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices"

          # CarbonCore owns the legacy File Manager entry points reexported by
          # CoreServices and, transitively, ApplicationServices.
          cp ${./darwin-sdk-carbon-core.tbd} \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/CarbonCore.framework/CarbonCore.tbd"
          ln -s ../../CarbonCore.tbd \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/CarbonCore.framework/Versions/A/CarbonCore.tbd"
          ln -s CarbonCore.tbd \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/CarbonCore.framework/Versions/A/CarbonCore"

          # Apple's CoreServices umbrella reexports its versioned, nested
          # LaunchServices framework. Keep the symbols in their canonical
          # owner so consumers such as OpenJDK's libnio can link only the
          # documented CoreServices umbrella without flattening the ABI.
          cp ${./darwin-sdk-launch-services.tbd} \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/LaunchServices.tbd"
          ln -s ../../LaunchServices.tbd \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices.tbd"
          ln -s LaunchServices.tbd \
            "$out/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices"

          # Dawn uses IOSurface-backed multiplanar Metal textures. Publish the
          # documented opaque reference, property keys, and geometry queries
          # as their own framework rather than treating them as IOKit symbols.
          ln -s ../../IOSurface.tbd \
            "$out/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface.tbd"
          ln -s IOSurface.tbd \
            "$out/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface"

          # CoreGraphics public headers and CoreGraphics.tbd come from _darwin-sdk/overlay.
          cp ${./darwin-sdk-coregraphics-jdk.h} \
            "$out/System/Library/Frameworks/CoreGraphics.framework/Headers/JDKSurface.h"
          ln -s ../../CoreGraphics.tbd \
            "$out/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics.tbd"
          ln -s CoreGraphics.tbd \
            "$out/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics"
          . ${coreVideoFragment}

          # Dawn's macOS backend is part of Workerd's normal source build.  Use
          # Darling's independently implemented public Metal declarations so
          # the open SDK retains that backend without importing an Xcode SDK.
          cp -R "$darlingMetalRoot/include/Metal/." \
            "$out/System/Library/Frameworks/Metal.framework/Headers/"
          sed -i 's/NS_ENUM(uint8,/NS_ENUM(uint8_t,/' \
            "$out/System/Library/Frameworks/Metal.framework/Headers/MTLTexture.h"
          # MTLColorWriteMask is a bitmask in Apple's public API. Darling's
          # independently implemented declaration used NS_ENUM, which makes
          # ordinary flag accumulation ill-typed in Objective-C++.
          sed -i 's/typedef NS_ENUM(NSUInteger, MTLColorWriteMask)/typedef NS_OPTIONS(NSUInteger, MTLColorWriteMask)/' \
            "$out/System/Library/Frameworks/Metal.framework/Headers/MTLRenderPipeline.h"
          # The independently implemented Metal headers intentionally grow in
          # small API slices. Dawn also names these modern state/encoder types;
          # keep their Objective-C identities available even where no method
          # declaration is needed for static dispatch.
          sed -i '/^@protocol MTLDevice <NSObject>$/i #import <Metal/MTLAOSDeviceTypes.h>' \
            "$out/System/Library/Frameworks/Metal.framework/Headers/MTLDevice.h"
          sed -i '/^@protocol MTLDevice <NSObject>$/a #import <Metal/MTLAOSDeviceMethods.h>' \
            "$out/System/Library/Frameworks/Metal.framework/Headers/MTLDevice.h"

          sed -i '/^#endif \/\/ _METAL_METAL_H_$/i #import <Metal/MTLAOSAdditionalTypes.h>' \
            "$out/System/Library/Frameworks/Metal.framework/Headers/Metal.h"
          mkdir -p "$out/share/licenses/darwin-sdk/darling-metal"
          cp -R "$darlingMetalRoot/LICENSES/." \
            "$out/share/licenses/darwin-sdk/darling-metal/"

          ln -s ../../Metal.tbd \
            "$out/System/Library/Frameworks/Metal.framework/Versions/A/Metal.tbd"
          ln -s Metal.tbd \
            "$out/System/Library/Frameworks/Metal.framework/Versions/A/Metal"

          # QuartzCore owns the layers which present both Metal drawables and
          # QEMU's Cocoa scanout. Keep their shared geometry tied to
          # CoreGraphics rather than introducing a second CGSize definition.
          cp ${./darwin-sdk-quartzcore-catransaction.h} \
            "$out/System/Library/Frameworks/QuartzCore.framework/Headers/CATransaction.h"
          cp ${./darwin-sdk-quartzcore-caopengl.h} \
            "$out/System/Library/Frameworks/QuartzCore.framework/Headers/CAOpenGLLayer.h"
          ln -s ../../QuartzCore.tbd \
            "$out/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore.tbd"
          ln -s QuartzCore.tbd \
            "$out/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore"

          # GLib uses Foundation's filesystem lookup API and AppKit's native
          # notification backend, while other consumers import both through
          # Cocoa. Publish the documented command-line Objective-C subset as
          # separate frameworks so Meson can discover each module normally.
          cp ${./darwin-sdk-foundation-nsdate.h} \
            "$out/System/Library/Frameworks/Foundation.framework/Headers/NSDate.h"
          cp ${./darwin-sdk-foundation-nsstring.h} \
            "$out/System/Library/Frameworks/Foundation.framework/Headers/NSString.h"
          cp ${./darwin-sdk-foundation-nsvalue.h} \
            "$out/System/Library/Frameworks/Foundation.framework/Headers/NSValue.h"
          cp ${./darwin-sdk-foundation-nspathutilities.h} \
            "$out/System/Library/Frameworks/Foundation.framework/Headers/NSPathUtilities.h"
          cp ${./darwin-sdk-foundation-jdk.h} \
            "$out/System/Library/Frameworks/Foundation.framework/Headers/NSJDKSurface.h"
          cp ${./darwin-sdk-foundation-jdk25.h} \
            "$out/System/Library/Frameworks/Foundation.framework/Headers/NSJDK25Surface.h"

          cp ${./darwin-sdk-appkit-jdk.h} \
            "$out/System/Library/Frameworks/AppKit.framework/Headers/NSJDKSurface.h"
          cp ${./darwin-sdk-appkit-nsfont.h} \
            "$out/System/Library/Frameworks/AppKit.framework/Headers/NSFont.h"
          cp ${./darwin-sdk-appkit-nsaccessibility.h} \
            "$out/System/Library/Frameworks/AppKit.framework/Headers/NSAccessibility.h"
          cp ${./darwin-sdk-appkit-jdk25.h} \
            "$out/System/Library/Frameworks/AppKit.framework/Headers/NSJDK25Surface.h"
          cp ${./darwin-sdk-appkit-wrapper.h} \
            "$out/System/Library/Frameworks/AppKit.framework/Headers/NSTrackingArea.h"
          cp ${./darwin-sdk-appkit-nsopengl.h} \
            "$out/System/Library/Frameworks/AppKit.framework/Headers/NSOpenGL.h"
          cp ${./darwin-sdk-appkit-nsrunningapplication.h} \
            "$out/System/Library/Frameworks/AppKit.framework/Headers/NSRunningApplication.h"

          cp ${./darwin-sdk-opengl.h} \
            "$out/System/Library/Frameworks/OpenGL.framework/Headers/OpenGL.h"
          cp ${./darwin-sdk-opengl.tbd} \
            "$out/System/Library/Frameworks/OpenGL.framework/OpenGL.tbd"
          ln -s ../../OpenGL.tbd \
            "$out/System/Library/Frameworks/OpenGL.framework/Versions/A/OpenGL.tbd"
          ln -s OpenGL.tbd \
            "$out/System/Library/Frameworks/OpenGL.framework/Versions/A/OpenGL"

          cp ${./darwin-sdk-foundation.tbd} \
            "$out/System/Library/Frameworks/Foundation.framework/Foundation.tbd"
          sed -i \
            '/_NSLog/r ${./darwin-sdk-foundation-jdk.tbd-exports}' \
            "$out/System/Library/Frameworks/Foundation.framework/Foundation.tbd"
          sed -i \
            '/_NSLog/r ${./darwin-sdk-foundation-jdk25.tbd-exports}' \
            "$out/System/Library/Frameworks/Foundation.framework/Foundation.tbd"
          ln -s ../../Foundation.tbd \
            "$out/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation.tbd"
          ln -s Foundation.tbd \
            "$out/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"

          cp ${./darwin-sdk-appkit.tbd} \
            "$out/System/Library/Frameworks/AppKit.framework/AppKit.tbd"
          sed -i \
            '/_NSBeep/r ${./darwin-sdk-appkit-jdk.tbd-exports}' \
            "$out/System/Library/Frameworks/AppKit.framework/AppKit.tbd"
          sed -i \
            '/_NSBeep/r ${./darwin-sdk-appkit-jdk25.tbd-exports}' \
            "$out/System/Library/Frameworks/AppKit.framework/AppKit.tbd"
          ln -s ../../AppKit.tbd \
            "$out/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit.tbd"
          ln -s AppKit.tbd \
            "$out/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"

          # Publish the source-backed public ApplicationServices ABI without
          # embedding another large static framework fragment in the builder argv.
          cp ${./darwin-sdk-application-services.h} \
            "$out/System/Library/Frameworks/ApplicationServices.framework/Headers/ApplicationServices.h"
          cp ${./darwin-sdk-application-services.tbd} \
            "$out/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices.tbd"
          ln -s ../../ApplicationServices.tbd \
            "$out/System/Library/Frameworks/ApplicationServices.framework/Versions/A/ApplicationServices.tbd"
          ln -s ApplicationServices.tbd \
            "$out/System/Library/Frameworks/ApplicationServices.framework/Versions/A/ApplicationServices"
          # Carbon is a public compatibility umbrella. Keep its exact source
          # contract in a source-backed asset so the SDK builder remains well
          # below Linux's per-argument execve limit.
          cp ${./darwin-sdk-carbon.h} \
            "$out/System/Library/Frameworks/Carbon.framework/Headers/Carbon.h"
          cp ${./darwin-sdk-carbon-ae.h} \
            "$out/System/Library/Frameworks/Carbon.framework/Headers/AEDataModel.h"
          cp ${./darwin-sdk-carbon-jdk.h} \
            "$out/System/Library/Frameworks/Carbon.framework/Headers/JDKSurface.h"
          cp ${./darwin-sdk-carbon.tbd} \
            "$out/System/Library/Frameworks/Carbon.framework/Carbon.tbd"
          ln -s ../../Carbon.tbd \
            "$out/System/Library/Frameworks/Carbon.framework/Versions/A/Carbon.tbd"
          ln -s Carbon.tbd \
            "$out/System/Library/Frameworks/Carbon.framework/Versions/A/Carbon"

          # OpenJDK 8 still consumes Apple's public JavaRuntimeSupport ABI.
          # Publish only the exact linked SDK contract verified against the
          # historical Apple SDK and current OpenJDK consumers; no framework
          # implementation or proprietary header payload is included.
          "$CONFIG_SHELL" ${javaRuntimeSupportFragment}

          # Hypervisor.framework headers and Hypervisor.tbd come from
          # _darwin-sdk/overlay; add the canonical versioned framework symlinks.
          ln -s ../../Hypervisor.tbd \
            "$out/System/Library/Frameworks/Hypervisor.framework/Versions/A/Hypervisor.tbd"
          ln -s Hypervisor.tbd \
            "$out/System/Library/Frameworks/Hypervisor.framework/Versions/A/Hypervisor"

          # Rust system monitors link OpenDirectory even when their own
          # references to its APIs are supplied through the Objective-C runtime.
          ln -s ../../OpenDirectory.tbd \
            "$out/System/Library/Frameworks/OpenDirectory.framework/Versions/A/OpenDirectory.tbd"
          ln -s OpenDirectory.tbd \
            "$out/System/Library/Frameworks/OpenDirectory.framework/Versions/A/OpenDirectory"

          cp ${./darwin-sdk-security.tbd} \
            "$out/System/Library/Frameworks/Security.framework/Security.tbd"

          # OpenJDK's native proxy selector consumes CFNetwork's documented
          # system-proxy API. These source-backed assets describe only that
          # public ABI; the target host provides the framework implementation.
          cp ${./darwin-sdk-cfnetwork.h} \
            "$out/System/Library/Frameworks/CFNetwork.framework/Headers/CFNetwork.h"
          cp ${./darwin-sdk-cf-proxy-support.h} \
            "$out/System/Library/Frameworks/CFNetwork.framework/Headers/CFProxySupport.h"
          cp ${./darwin-sdk-cfnetwork.tbd} \
            "$out/System/Library/Frameworks/CFNetwork.framework/CFNetwork.tbd"
          ln -s ../../CFNetwork.tbd \
            "$out/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork.tbd"
          ln -s CFNetwork.tbd \
            "$out/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork"

          # Darwin's libc, libdl, libm, pthread, resolv, and libutil symbols
          # are all re-exported by libSystem.  Make the traditional linker
          # names resolve to the same textual stub without shipping binaries.
          for library in c dl m pthread resolv util; do
            ln -s libSystem.tbd "$out/usr/lib/lib$library.tbd"
          done
          # Mach-O load commands retain Apple's versioned dylib install names.
          # Flat-namespace links follow those transitive names through the SDK,
          # so provide canonical aliases to the corresponding textual stubs.
          ln -s libSystem.tbd "$out/usr/lib/libSystem.B.dylib"
          ln -s libobjc.tbd "$out/usr/lib/libobjc.A.dylib"
        '';
      }
    ];

    dontStrip = true;
    dontPatchELF = true;
    dontNukeRefs = true;

    meta = {
      description = "Redistributable Darwin headers and system link stubs";
      homepage = "https://ziglang.org/";
      license = "APSL-1.1 AND APSL-2.0 AND BSD-3-Clause AND MIT AND (Apache-2.0 WITH Swift-exception)";
      platforms = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
    };
  }
