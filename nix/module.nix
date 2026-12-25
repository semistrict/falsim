# The NixOS module, `programs.falsim`: installs falsim, adds the binary
# cache Falsim's builds are in, on AMD Zen can set the branch counter
# workaround at every boot so runs use counter time (docs/pmu.md), and can
# tell Nix the machine builds derivations that run Falsim on its CPU
# vendor. The flake passes its own package as the default.
{ falsim }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.falsim;

  # The system feature a derivation that runs Falsim in its build names in
  # `requiredSystemFeatures`. It carries the CPU vendor because the guest's
  # fixed CPU model keeps the host's: AMD and Intel make different runs of
  # the same inputs.
  feature = vendor: "falsim-${vendor}";

  # The cache CI pushes main's guest kernel and initramfs to
  # (.github/workflows/ci.yml).
  cache = "https://semistrict-falsum.cachix.org";
  cacheKey = "semistrict-falsum.cachix.org-1:CiaiDJ7s7ByIRZHsZUPJNF3yxOLmt8bS7NGV2nd2NmI=";
in
{
  options.programs.falsim = {
    enable = lib.mkEnableOption "Falsim, deterministic Linux VMs you can scrub, rewind and fork";

    package = lib.mkOption {
      type = lib.types.package;
      default = falsim;
      description = "The falsim package to install.";
    };

    binaryCache = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Add ${cache} to Nix's substituters. It holds the VM kernel
        and initramfs, and the kernel's debug output, which
        `falsim gdb` fetches the first time it runs; nothing else has it.
      '';
    };

    amdBranchCounterWorkaround = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Set rr's workaround for AMD Zen's branch counter at boot, as
        `sudo falsim pmu enable` does until reboot, so runs can let the
        VM's clock follow its work. This sets bit 54 of MSR 0xc0011020
        on every CPU, which changes how the CPU speculates around locked
        instructions for every program on the machine. Nix builds see the
        workaround too, through its marker in the build sandbox.
      '';
    };

    systemFeature = lib.mkOption {
      type = lib.types.nullOr (
        lib.types.enum [
          "amd"
          "intel"
        ]
      );
      default = null;
      description = ''
        This machine's CPU vendor, to add `falsim-amd` or `falsim-intel`
        to Nix's system features, so derivations that run Falsim in their
        build and name that feature in `requiredSystemFeatures` build
        here. Runs of the same inputs are the same on every host of one
        vendor, and differ between vendors. Set it only where
        `falsim doctor` reports kvm, the CPU and counter time as ok. On
        AMD Zen, counter time needs `amdBranchCounterWorkaround` as well.
      '';
    };
  };

  config = lib.mkMerge [
    (lib.mkIf cfg.enable {
      environment.systemPackages = [ cfg.package ];
    })

    (lib.mkIf (cfg.enable && cfg.binaryCache) {
      nix.settings.extra-substituters = [ cache ];
      nix.settings.extra-trusted-public-keys = [ cacheKey ];
    })

    # extra-system-features adds to NixOS's own list (kvm, big-parallel,
    # ...) where system-features would replace it.
    (lib.mkIf (cfg.enable && cfg.systemFeature != null) {
      nix.settings.extra-system-features = [ (feature cfg.systemFeature) ];
    })

    # Falsim finds the PMUs of the host, and on a hybrid Intel CPU the core
    # kind of each CPU, in sysfs (EVENT_SOURCES in
    # crates/falsim-vmm/src/pmu.rs). A Nix build has no /sys, so these go
    # into the sandbox. The entries in /sys/bus/event_source/devices are
    # symlinks to /sys/devices/<pmu>, so the targets go in too. Without
    # them, Falsim refuses a hybrid host and names these paths. The `?`
    # skips a path that this host does not have: a PMU of another kind of
    # core, or all of them on a kernel without perf events, so that the
    # paths do not stop the machine's other builds.
    (lib.mkIf cfg.enable {
      nix.settings.extra-sandbox-paths = [
        "/sys/bus/event_source?"
        "/sys/devices/cpu?"
        "/sys/devices/cpu_core?"
        "/sys/devices/cpu_atom?"
        "/sys/devices/cpu_lowpower?"
      ];
    })
    # A oneshot at boot, since the MSR bit resets with the CPU. It runs once
    # the msr module is loaded, and has modprobe for a switch that has not
    # loaded it yet. A Nix build cannot read the MSRs, so the directory of
    # the marker `falsim pmu enable` writes (WORKAROUND_MARKER in
    # crates/falsim-core/src/pmu.rs) goes into the sandbox, where Falsim
    # finds it; the `?` lets builds run before the oneshot has made it.
    (lib.mkIf (cfg.enable && cfg.amdBranchCounterWorkaround) {
      boot.kernelModules = [ "msr" ];
      systemd.services.falsim-pmu = {
        description = "Make the AMD branch counter exact for Falsim";
        wantedBy = [ "multi-user.target" ];
        after = [ "systemd-modules-load.service" ];
        path = [ pkgs.kmod ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${lib.getExe cfg.package} pmu enable";
        };
      };
    })

    # The directory of the marker and of the verdict of the self-test, for
    # Nix builds (see above and below).
    (lib.mkIf (cfg.enable && (cfg.amdBranchCounterWorkaround || cfg.systemFeature != null)) {
      nix.settings.extra-sandbox-paths = [ "/run/falsim?" ];
    })

    # A machine that builds with Falsim runs the self-test of the counter
    # one time at boot, after the workaround, and keeps the verdict in
    # /run/falsim (HOST_SELFTEST in crates/falsim-core/src/pmu.rs). Each
    # Nix build has a new home, so without it, each build runs the
    # self-test again. A build that finds no verdict runs the self-test.
    (lib.mkIf (cfg.enable && cfg.systemFeature != null) {
      systemd.services.falsim-pmu-selftest = {
        description = "Test the branch counter for Falsim";
        wantedBy = [ "multi-user.target" ];
        after = [ "falsim-pmu.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${lib.getExe cfg.package} pmu selftest";
        };
      };
    })
  ];
}
