# `nix build .#release`: the command's release asset, for people without
# Nix. It holds a static falsim, the guest kernel (its vmlinux, which the
# VM boots and `falsim gdb` reads) and initramfs, the kernel's gdb
# scripts, static mkfs.erofs and
# GNU tar for building input images, static dump.erofs for `falsim gdb` to
# read files out of them, and a launcher that points falsim at all of
# them. The host needs only /dev/kvm; `falsim nix` also needs nix on PATH.
#
# The file and the directory it unpacks to carry no version, so the
# release workflow's assets have the same URL under releases/latest.
{
  pkgs,
  rust,
  kernel,
  guest,
  nixseparatedebuginfod2,
  commit,
}:
let
  inherit (pkgs) lib;
  system = pkgs.stdenv.hostPlatform.system;
  bootImage = kernel.bootImage or "vmlinux";

  # The engine built against musl, with dependencies of its own: the
  # dynamically linked package's are for another target. fixupPhase strips
  # debug info from the static binary, so disable DWARF generation during
  # ThinLTO to speed up release builds and shrink cached artifacts.
  static = rust.craneLibStatic.buildPackage (
    rust.engine
    // {
      pname = "falsim-static";
      CARGO_PROFILE_RELEASE_DEBUG = "none";
      cargoArtifacts = rust.craneLibStatic.buildDepsOnly (
        rust.engineDeps
        // {
          pname = "falsim-static";
          CARGO_PROFILE_RELEASE_DEBUG = "none";
          doCheck = false;
        }
      );
      # The unit tests run in the dynamically linked package.
      doCheck = false;
      # The commit, for `falsim --version`, as in nix/falsim.nix.
      FALSIM_COMMIT = commit;
    }
  );

  # Static musl libbsd's explicit_bzero test fails sigaltstack() on x86_64
  # CPUs whose XSAVE frame exceeds musl's 4 KiB MINSIGSTKSZ (such as AVX-512).
  staticErofsUtils =
    if pkgs.stdenv.hostPlatform.isx86_64 then
      (pkgs.pkgsStatic.extend (
        _: prev: {
          libbsd = prev.libbsd.overrideAttrs { doCheck = false; };
        }
      )).erofs-utils
    else
      pkgs.pkgsStatic.erofs-utils;

  # Static GNU tar fails to link against static libacl, which defines the
  # same xattr helpers; images are built from the store, which has no ACLs.
  # The override rebuilds tar from source, and its test suite writes sparse
  # files larger than a CI runner's free disk, so the tests are skipped.
  staticTar = (pkgs.pkgsStatic.gnutar.override { acl = null; }).overrideAttrs { doCheck = false; };

  # Named for `falsim gdb` without being shipped: on a host with Nix, the
  # kernel's DWARF and the debuginfod server are fetched from the binary
  # caches the first time someone debugs. Without Nix, the kernel's DWARF
  # and sources are a release asset of their own (nix/release-debug.nix),
  # which the launcher names when it is unpacked next to this one.
  kernelDebug = builtins.unsafeDiscardStringContext "${kernel.debug}";
  debuginfod = builtins.unsafeDiscardStringContext (lib.getExe nixseparatedebuginfod2);

  launcher = pkgs.writeText "falsim" ''
    #!/bin/sh
    # Points falsim at the guest shipped next to it, unless the environment
    # already names one, and puts the shipped tools first on PATH. The
    # kernel's DWARF is the debug release unpacked next to this one when
    # it is there, else the kernel's debug output in the store.
    here=$(dirname "$(readlink -f "$0")")
    PATH="$here/../libexec/falsim-tools:$PATH"
    export PATH
    : "''${FALSIM_KERNEL:=$here/../share/falsim/${bootImage}}"
    : "''${FALSIM_INITRD:=$here/../share/falsim/initrd}"
    debug=$(readlink -f "$here/../../falsim-debug-${system}")
    if [ -z "''${FALSIM_KERNEL_DEBUG:-}" ] && [ -e "$debug/lib/debug/vmlinux" ]; then
      FALSIM_KERNEL_DEBUG=$debug
    fi
    : "''${FALSIM_KERNEL_DEBUG:=${kernelDebug}}"
    : "''${FALSIM_DEBUGINFOD:=${debuginfod}}"
    export FALSIM_KERNEL FALSIM_INITRD FALSIM_KERNEL_DEBUG FALSIM_DEBUGINFOD
    exec "$here/../libexec/falsim" "$@"
  '';
in
pkgs.runCommand "falsim-release" { } ''
  dir=falsim-${system}
  mkdir -p $dir/bin $dir/libexec $dir/share/falsim
  cp ${static}/bin/falsim $dir/libexec/falsim
  mkdir -p $dir/libexec/falsim-tools
  cp ${staticErofsUtils}/bin/mkfs.erofs ${staticErofsUtils}/bin/dump.erofs \
    ${staticTar}/bin/tar $dir/libexec/falsim-tools/
  install -m 755 ${launcher} $dir/bin/falsim
  cp -r ${kernel}/vmlinux ${lib.optionalString (bootImage != "vmlinux") "${kernel}/${bootImage}"} \
    ${kernel}/vmlinux-gdb.py ${kernel}/scripts \
    ${guest.initrd}/initrd $dir/share/falsim/
  chmod -R u+w $dir/share/falsim
  cp ${../LICENSE} $dir/LICENSE

  # Completions and man pages where a prefix keeps them, which man finds
  # from bin on PATH.
  mkdir -p $dir/share/man/man1 $dir/share/bash-completion/completions \
    $dir/share/zsh/site-functions $dir/share/fish/vendor_completions.d
  ${static}/bin/falsim generate man $dir/share/man/man1
  ${static}/bin/falsim generate completions bash > $dir/share/bash-completion/completions/falsim
  ${static}/bin/falsim generate completions zsh > $dir/share/zsh/site-functions/_falsim
  ${static}/bin/falsim generate completions fish > $dir/share/fish/vendor_completions.d/falsim.fish

  mkdir -p $out
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@1 \
    -czf $out/$dir.tar.gz $dir
''
