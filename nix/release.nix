# `nix build .#release`: the command's release asset, for people without
# Nix. It holds a static falsum, the guest kernel (its vmlinux, which the
# VM boots and `falsum gdb` reads) and initramfs, the kernel's gdb
# scripts, static mkfs.erofs and
# GNU tar for building input images, static dump.erofs for `falsum gdb` to
# read files out of them, and a launcher that points falsum at all of
# them. The host needs only /dev/kvm; `falsum nix` also needs nix on PATH.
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
  # dynamically linked package's are for another target.
  static = rust.craneLibStatic.buildPackage (
    rust.engine
    // {
      pname = "falsum-static";
      cargoArtifacts = rust.craneLibStatic.buildDepsOnly (
        rust.engine
        // {
          pname = "falsum-static";
          doCheck = false;
        }
      );
      # The unit tests run in the dynamically linked package.
      doCheck = false;
      # The commit, for `falsum --version`, as in nix/falsum.nix.
      FALSUM_COMMIT = commit;
    }
  );

  # Static GNU tar fails to link against static libacl, which defines the
  # same xattr helpers; images are built from the store, which has no ACLs.
  # The override rebuilds tar from source, and its test suite writes sparse
  # files larger than a CI runner's free disk, so the tests are skipped.
  staticTar = (pkgs.pkgsStatic.gnutar.override { acl = null; }).overrideAttrs { doCheck = false; };

  # Named for `falsum gdb` without being shipped: on a host with Nix, the
  # kernel's DWARF and the debuginfod server are fetched from the binary
  # caches the first time someone debugs. Without Nix, the kernel's DWARF
  # and sources are a release asset of their own (nix/release-debug.nix),
  # which the launcher names when it is unpacked next to this one.
  kernelDebug = builtins.unsafeDiscardStringContext "${kernel.debug}";
  debuginfod = builtins.unsafeDiscardStringContext (lib.getExe nixseparatedebuginfod2);

  launcher = pkgs.writeText "falsum" ''
    #!/bin/sh
    # Points falsum at the guest shipped next to it, unless the environment
    # already names one, and puts the shipped tools first on PATH. The
    # kernel's DWARF is the debug release unpacked next to this one when
    # it is there, else the kernel's debug output in the store.
    here=$(dirname "$(readlink -f "$0")")
    PATH="$here/../libexec/falsum-tools:$PATH"
    export PATH
    : "''${FALSUM_KERNEL:=$here/../share/falsum/${bootImage}}"
    : "''${FALSUM_INITRD:=$here/../share/falsum/initrd}"
    debug=$(readlink -f "$here/../../falsum-debug-${system}")
    if [ -z "''${FALSUM_KERNEL_DEBUG:-}" ] && [ -e "$debug/lib/debug/vmlinux" ]; then
      FALSUM_KERNEL_DEBUG=$debug
    fi
    : "''${FALSUM_KERNEL_DEBUG:=${kernelDebug}}"
    : "''${FALSUM_DEBUGINFOD:=${debuginfod}}"
    export FALSUM_KERNEL FALSUM_INITRD FALSUM_KERNEL_DEBUG FALSUM_DEBUGINFOD
    exec "$here/../libexec/falsum" "$@"
  '';
in
pkgs.runCommand "falsum-release" { } ''
  dir=falsum-${system}
  mkdir -p $dir/bin $dir/libexec $dir/share/falsum
  cp ${static}/bin/falsum $dir/libexec/falsum
  mkdir -p $dir/libexec/falsum-tools
  cp ${pkgs.pkgsStatic.erofs-utils}/bin/mkfs.erofs ${pkgs.pkgsStatic.erofs-utils}/bin/dump.erofs \
    ${staticTar}/bin/tar $dir/libexec/falsum-tools/
  install -m 755 ${launcher} $dir/bin/falsum
  cp -r ${kernel}/vmlinux ${lib.optionalString (bootImage != "vmlinux") "${kernel}/${bootImage}"} \
    ${kernel}/vmlinux-gdb.py ${kernel}/scripts \
    ${guest.initrd}/initrd $dir/share/falsum/
  chmod -R u+w $dir/share/falsum
  cp ${../LICENSE} $dir/LICENSE

  # Completions and man pages where a prefix keeps them, which man finds
  # from bin on PATH.
  mkdir -p $dir/share/man/man1 $dir/share/bash-completion/completions \
    $dir/share/zsh/site-functions $dir/share/fish/vendor_completions.d
  ${static}/bin/falsum generate man $dir/share/man/man1
  ${static}/bin/falsum generate completions bash > $dir/share/bash-completion/completions/falsum
  ${static}/bin/falsum generate completions zsh > $dir/share/zsh/site-functions/_falsum
  ${static}/bin/falsum generate completions fish > $dir/share/fish/vendor_completions.d/falsum.fish

  mkdir -p $out
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@1 \
    -czf $out/$dir.tar.gz $dir
''
