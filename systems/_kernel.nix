##! Selects the exact kernel package for the host system.
##!
##! The initrd builder consumes `aos.kernel.selected` as a build-time input and
##! installs its module tree under `/lib/modules/<release>`. Keeping the kernel
##! package out of `aos.boot.initrd.packageRoots` avoids bundling a redundant
##! copy of `/boot/vmlinuz-*` and `/boot/System.map-*` inside `initrd.img`.
{
  config,
  pkgs,
  ...
}: {
  aos.kernel.packageRoot = pkgs.linux;
  environment.systemPackages = [config.aos.kernel.packageRoot];
}
