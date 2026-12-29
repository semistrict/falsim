# The guest's user space: falsim-init, built static against musl so the
# initramfs needs nothing else, and the initramfs itself.
#
# The initramfs is laid out like the Nix build sandbox: /bin/sh is the
# sandbox shell, /etc/passwd and /etc/group name nixbld and nobody, and
# /build is the builder's home. The monitor appends one more archive at
# run time with the job to run. The archive here is uncompressed, since
# the guest would only spend exits decompressing it, and reproducible:
# every file owned by root with the same timestamp, in sorted order.
{ pkgs }:
let
  inherit (pkgs) lib;

  # Guest userspace is always Linux (static musl matching the host CPU arch).
  # On macOS Apple Silicon (`aarch64-darwin`), cross-compile against aarch64-linux-musl.
  linuxPkgs =
    if pkgs.stdenv.hostPlatform.isLinux then pkgs else pkgs.pkgsCross.aarch64-multiplatform;
  staticPkgs = linuxPkgs.pkgsStatic;

  # The init is a workspace of its own, so nothing else in the tree
  # changes its source.
  src = lib.fileset.toSource {
    root = ../crates/falsim-init;
    fileset = lib.fileset.unions [
      ../crates/falsim-init/Cargo.toml
      ../crates/falsim-init/Cargo.lock
      ../crates/falsim-init/src
    ];
  };

  initVersion = (lib.importTOML ../crates/falsim-init/Cargo.toml).package.version;

  # nixpkgs' buildRustPackage rather than crane, which the other Rust
  # packages use (nix/crane.nix): crane's build embeds other paths for the
  # dependencies' sources, so the binary, and with it the initramfs whose
  # hash is part of every run's id, would change. The init has four
  # dependencies and is rebuilt only when the init itself changes.
  init = staticPkgs.rustPlatform.buildRustPackage {
    pname = "falsim-init";
    version = initVersion;
    inherit src;
    cargoLock.lockFile = ../crates/falsim-init/Cargo.lock;
    meta.mainProgram = "falsim-init";
  };

  # The init's lints (its Cargo.toml's [lints]), checked in a build of
  # its own for the host: clippy-driver in the init's build would make a
  # new initramfs, and every recording's guest with it, whenever clippy
  # changed. The init and its four dependencies compile in seconds.
  clippy = linuxPkgs.rustPlatform.buildRustPackage {
    pname = "falsim-init-clippy";
    version = initVersion;
    inherit src;
    cargoLock.lockFile = ../crates/falsim-init/Cargo.lock;
    nativeBuildInputs = [ linuxPkgs.clippy ];

    # The engine's clippy.toml, which lets tests unwrap.
    CLIPPY_CONF_DIR = lib.fileset.toSource {
      root = ../.;
      fileset = ../clippy.toml;
    };
    CARGO_BUILD_WARNINGS = "deny";
    buildPhase = ''
      runHook preBuild
      cargo clippy --all-targets --offline --locked
      runHook postBuild
    '';
    doCheck = false;
    installPhase = "touch $out";
  };

  # The shell Nix bind-mounts at /bin/sh in its sandbox, so builders see
  # the same one here. The static binary is copied in rather than linked
  # to its store path, so a run needs nothing from the store beyond the
  # derivation's own inputs, and a falsim installed without Nix works.
  sandboxShell = linuxPkgs.busybox-sandbox-shell;

  # For `falsim shell`: a static busybox whose ash has line editing,
  # history and completion, and its applets, which stand in for tools a
  # job's PATH lacks. falsim-init's TOOLS_DIR.
  tools = staticPkgs.busybox;

  # Minimal static mke2fs for formatting blank virtual disks (`disk_mib`) as
  # deterministic ext4 on first boot (falsim-init's MKE2FS_BIN). Built with
  # e2fsprogs's bundled libuuid/libblkid and no fuse/libarchive/nls deps so
  # cross and static builds stay fast and self-contained.
  mke2fs = staticPkgs.stdenv.mkDerivation {
    pname = "falsim-mke2fs";
    inherit (linuxPkgs.e2fsprogs) version src;
    depsBuildBuild = [ pkgs.buildPackages.stdenv.cc ];
    configureFlags = [
      "BUILD_CC=${pkgs.buildPackages.stdenv.cc}/bin/cc"
      "--disable-nls"
      "--disable-fuse2fs"
      "--disable-defrag"
      "--disable-debugfs"
      "--disable-imager"
      "--disable-resizer"
      "--disable-uuidd"
      "--disable-fsck"
      "--disable-elf-shlibs"
      "--enable-libuuid"
      "--enable-libblkid"
      "--with-libarchive=no"
    ];
    buildPhase = ''
      runHook preBuild
      make -j$NIX_BUILD_CORES libs
      make -j$NIX_BUILD_CORES -C misc mke2fs
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 misc/mke2fs $out/bin/mke2fs
      runHook postInstall
    '';
  };

  # Universal zero-dependency Antithesis libvoidstar.so runtime shim for the
  # guest architecture. Built with -nostdlib and direct Linux syscalls so one
  # ELF shared object loads inside glibc, musl, distroless, and NixOS guest
  # containers with zero DT_NEEDED dependencies.
  libvoidstar = linuxPkgs.stdenv.mkDerivation {
    pname = "falsim-libvoidstar";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../sdk/c;
      fileset = ../sdk/c/libvoidstar.c;
    };
    hardeningDisable = [ "all" ];
    buildPhase = ''
      runHook preBuild
      $CC -shared -fPIC -O2 -Wall -Wextra -Werror \
        ${lib.optionalString linuxPkgs.stdenv.hostPlatform.isAarch64 "-mno-outline-atomics"} \
        -nostdlib -fno-stack-protector -fno-asynchronous-unwind-tables \
        -fno-tree-loop-distribute-patterns -fvisibility=hidden \
        -Wl,-soname,libvoidstar.so \
        libvoidstar.c -o libvoidstar.so
      undef=$($NM -u libvoidstar.so)
      if [ -n "$undef" ]; then
        echo "libvoidstar.so has unexpected undefined symbols:" >&2
        echo "$undef" >&2
        exit 1
      fi
      needed=$($READELF -d libvoidstar.so)
      case "$needed" in
        *"(NEEDED)"*)
          echo "libvoidstar.so has unexpected DT_NEEDED entries:" >&2
          echo "$needed" >&2
          exit 1
          ;;
      esac
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 libvoidstar.so $out/lib/libvoidstar.so
      runHook postInstall
    '';
  };

  # Freestanding AArch64 shadow code-cache binary rewriter for deterministic
  # software branch counting on ARM64 hosts without guest branch PMU.
  # Built with staticPkgs.rustPlatform (matching falsim-init) so no extra
  # Rust cross-toolchain is needed; trampolines save/restore q0-q31 under
  # target_feature = "neon".
  swcountSrc = lib.fileset.toSource {
    root = ../crates/falsim-swcount;
    fileset = lib.fileset.unions [
      ../crates/falsim-swcount/Cargo.toml
      ../crates/falsim-swcount/Cargo.lock
      ../crates/falsim-swcount/.cargo/config.toml
      ../crates/falsim-swcount/src
    ];
  };

  swcountVersion = (lib.importTOML ../crates/falsim-swcount/Cargo.toml).package.version;

  swcount =
    if linuxPkgs.stdenv.hostPlatform.isAarch64 then
      staticPkgs.rustPlatform.buildRustPackage {
        pname = "falsim-swcount";
        version = swcountVersion;
        src = swcountSrc;
        cargoLock.lockFile = ../crates/falsim-swcount/Cargo.lock;
        nativeBuildInputs = [ pkgs.buildPackages.lld ];
        # cargo-auditable injects GCC-style `-Wl,-u,AUDITABLE_VERSION_INFO`,
        # which raw ld.lld rejects for this freestanding `-nostdlib` binary.
        auditable = false;
        # nixpkgs' cargoBuildHook overrides CARGO_TARGET_*_LINKER in `env`,
        # so pass the linker via `--config` (which takes precedence over env).
        cargoBuildFlags = [
          "--config"
          ''target.aarch64-unknown-linux-musl.linker="${pkgs.buildPackages.lld}/bin/ld.lld"''
        ];
        buildFeatures = [ "linux-exec" ];
        doCheck = false;
        meta.mainProgram = "falsim-swcount";
      }
    else
      null;

  # Host-runnable busybox for listing applets when cross-building initrd.
  hostBusybox =
    if pkgs.stdenv.buildPlatform == pkgs.stdenv.hostPlatform && pkgs.stdenv.hostPlatform.isLinux then
      tools
    else
      pkgs.buildPackages.busybox;

  passwd = pkgs.writeText "passwd" ''
    root:x:0:0:Nix build user:/build:/noshell
    nixbld:x:1000:100:Nix build user:/build:/noshell
    nobody:x:65534:65534:Nobody:/:/noshell
  '';
  group = pkgs.writeText "group" ''
    root:x:0:
    nixbld:!:100:
    nogroup:x:65534:
  '';
  hosts = pkgs.writeText "hosts" ''
    127.0.0.1 localhost
    ::1 localhost
  '';

  initrd =
    pkgs.runCommand "falsim-initrd"
      {
        nativeBuildInputs = [ pkgs.buildPackages.cpio ];
      }
      ''
        mkdir -p root/{dev,proc,sys,tmp,build,etc,bin,nix,falsim,usr/lib}
        cp ${init}/bin/falsim-init root/init
        mkdir -p root/falsim/tools/bin root/falsim/lib
        cp ${tools}/bin/busybox root/falsim/tools/busybox
        cp ${mke2fs}/bin/mke2fs root/falsim/tools/mke2fs
        ${lib.optionalString (swcount != null) ''
          cp ${swcount}/bin/falsim-swcount root/falsim/tools/falsim-swcount
        ''}
        cp ${libvoidstar}/lib/libvoidstar.so root/falsim/lib/libvoidstar.so
        ln -s /falsim/lib/libvoidstar.so root/usr/lib/libvoidstar.so
        for applet in $(${hostBusybox}/bin/busybox --list); do
          ln -s ../busybox root/falsim/tools/bin/$applet
        done
        cp ${sandboxShell}/bin/busybox root/bin/sh
        cp ${passwd} root/etc/passwd
        cp ${group} root/etc/group
        cp ${hosts} root/etc/hosts
        chmod 1777 root/tmp
        chmod -R u+w root
        find root -exec touch -h -d @1 {} +

        mkdir -p $out
        (cd root && find . | LC_ALL=C sort | cpio -o -H newc --reproducible -R 0:0 --quiet) > $out/initrd
      '';
in
{
  inherit
    init
    initrd
    libvoidstar
    swcount
    clippy
    ;
}
