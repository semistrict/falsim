# `nix build .#falsim`: the falsim command, wrapped with the guest it boots
# and the tools it calls to build input images. nix itself is left to the
# user's PATH, so derivations resolve against the user's own store and
# settings.
{
  pkgs,
  rust,
  kernel,
  guest,
  nixseparatedebuginfod2,
  gdb,
  commit,
}@args:
let
  inherit (pkgs) lib;
  isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
  bootImage = kernel.bootImage or "vmlinux";

  # The workspace's dependencies, compiled once per third-party Cargo.lock
  # graph (nix/crane.nix). The tests' dev-dependencies are among them.
  cargoArtifacts = rust.craneLib.buildDepsOnly (
    rust.engineDeps
    // {
      pname = "falsim";
      cargoTestExtraArgs = "--no-run --workspace";
    }
  );

  # The C compiler the tests build guest programs with, some of them static.
  # The static C library is given to those links alone: anywhere else on the
  # linker's path, it is linked into the falsim command as well.
  testCc = pkgs.writeShellScript "falsim-test-cc" ''
    for arg; do
      if [ "$arg" = -static ]; then
        set -- "$@" -L${pkgs.glibc.static}/lib
        break
      fi
    done
    exec ${pkgs.stdenv.cc}/bin/cc "$@"
  '';

  unwrapped = rust.craneLib.buildPackage (
    rust.engine
    // rust.clippy
    // lib.optionalAttrs (!isDarwin) {
      # Set as cargo starts each test, since a CC that differs from the
      # dependencies' build would compile them again.
      "CARGO_TARGET_${pkgs.stdenv.hostPlatform.rust.cargoEnvVarTarget}_RUNNER" = "env CC=${testCc}";
    }
    // {
      pname = "falsim";
      inherit cargoArtifacts;
      # The workspace's unit tests, linted as they compile (nix/crane.nix);
      # the ones that need /dev/kvm or Hypervisor.framework entitlement run
      # outside the sandbox.
      cargoTestExtraArgs = "--workspace" + lib.optionalString isDarwin " -- --skip erofs --skip image::tests --skip maps::tests";
      # The commit, for `falsim --version`; given to this build alone, so
      # the dependencies' build does not change with every commit.
      FALSIM_COMMIT = commit;
      # Completions for bash, zsh and fish and a man page per command, from
      # the command's own definitions.
      nativeBuildInputs = [
        pkgs.installShellFiles
      ]
      ++ lib.optionals isDarwin [ pkgs.darwin.sigtool ];
      postInstall = ''
        ${lib.optionalString isDarwin ''
          codesign --sign - --entitlements ${../crates/falsim/entitlements.plist} --force $out/bin/falsim
        ''}
        installShellCompletion --cmd falsim \
          --bash <($out/bin/falsim generate completions bash) \
          --zsh <($out/bin/falsim generate completions zsh) \
          --fish <($out/bin/falsim generate completions fish)
        $out/bin/falsim generate man man
        installManPage man/*.1
      '';
      # erofs-utils for the test that reads a file out of an image, and a home
      # for the virtual disks' tests, which keep their files under it.
      nativeCheckInputs = [
        pkgs.cpio
        pkgs.writableTmpDirAsHomeHook
      ]
      ++ lib.optionals (!isDarwin) [ pkgs.erofs-utils ];
      meta = {
        description = "Run Linux workloads in a deterministic VM, then scrub, rewind and fork them";
        mainProgram = "falsim";
        license = lib.licenses.mit;
        platforms = [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
        ];
      };
    }
  );

  # What only `falsim gdb` needs, named without depending on it, so the
  # package's closure stays without them: the kernel's DWARF, which runs
  # record the path of, and nixseparatedebuginfod2, the debuginfod server
  # that hands gdb DWARF and source files from the store and
  # cache.nixos.org. `falsim gdb` fetches each the first time it runs.
  kernelDebug = builtins.unsafeDiscardStringContext "${kernel.debug}";
  debuginfod =
    if nixseparatedebuginfod2 != null then
      builtins.unsafeDiscardStringContext (lib.getExe nixseparatedebuginfod2)
    else
      null;

  runtimeTools = [
    pkgs.gnutar
  ]
  ++ lib.optionals (!isDarwin) [ pkgs.erofs-utils ];
in
pkgs.runCommand "falsim"
  {
    nativeBuildInputs = [
      pkgs.makeWrapper
      pkgs.lndir
    ];
    inherit (unwrapped) meta;
    passthru = {
      inherit unwrapped;
      # This package with a guest kernel that has `extraConfig` merged
      # over its config (nix/kernel.nix).
      withKernelConfig =
        extraConfig:
        import ./falsim.nix (
          args
          // {
            kernel = kernel.withConfig extraConfig;
          }
        );
    };
  }
  ''
    mkdir -p $out/bin $out/share
    lndir -silent ${unwrapped}/share $out/share
    # Builds use the guest pinned by this package, independent of the
    # environment overrides that interactive runs accept.
    mkdir -p $out/share/falsim
    ln -s ${kernel}/${bootImage} $out/share/falsim/${bootImage}
    ${lib.optionalString (bootImage != "vmlinux") ''
      ln -s ${kernel}/vmlinux $out/share/falsim/vmlinux
    ''}
    ln -s ${guest.initrd}/initrd $out/share/falsim/initrd
    makeWrapper ${unwrapped}/bin/falsim $out/bin/falsim \
      --prefix PATH : ${lib.makeBinPath runtimeTools} \
      --set FALSIM_RUNTIME $out \
      --set-default FALSIM_KERNEL ${kernel}/${bootImage} \
      --set-default FALSIM_INITRD ${guest.initrd}/initrd \
      --set-default FALSIM_KERNEL_DEBUG ${kernelDebug}${lib.optionalString (debuginfod != null) " \\\n      --set-default FALSIM_DEBUGINFOD ${debuginfod}"}${lib.optionalString (gdb != null) " \\\n      --set-default FALSIM_GDB ${gdb}/bin/gdb"}
  ''
