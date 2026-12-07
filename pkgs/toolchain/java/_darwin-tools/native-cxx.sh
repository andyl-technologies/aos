# HotSpot's ADLC executable is a Linux build-time generator, despite being
# configured inside the target VM build. Keep it on the native compiler and
# strip only target-driver state which cannot apply to a Linux executable.
native_hardening=
for token in $AOS_HARDENING_ENABLE; do
  case "$token" in
    pacret) ;;
    *) native_hardening="$native_hardening $token" ;;
  esac
done
export AOS_HARDENING_ENABLE="$native_hardening"
unset AOS_TARGET_ARCH AOS_TARGET_PLATFORM
unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH
unset MACOSX_DEPLOYMENT_TARGET NIX_CFLAGS_COMPILE NIX_CFLAGS_LINK NIX_LDFLAGS SDKROOT

native_args=()
skip_next=false
for arg in "$@"; do
  if $skip_next; then
    skip_next=false
    continue
  fi
  case "$arg" in
    -arch|-framework|-isysroot)
      skip_next=true
      ;;
    -flimit-debug-info|-Qunused-arguments|-mbranch-protection=pac-ret|-mstack-alignment=*|-mmacosx-version-min=*|-stdlib=libc++|--sysroot=*|-Wno-format)
      ;;
    *)
      native_args+=("$arg")
      ;;
  esac
done

exec "@nativeCxx@" "${native_args[@]}" -std=gnu++98
