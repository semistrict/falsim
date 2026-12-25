# The NixOS module, `programs.falsum`: installs falsum, adds the binary
# cache Falsum's builds are in, on AMD Zen can set the branch counter
# workaround at every boot so runs use counter time (docs/pmu.md), and can
# tell Nix the machine builds derivations that run Falsum on its CPU
# vendor. The flake passes its own package as the default.
{ falsum }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.falsum;

  # The system feature a derivation that runs Falsum in its build names in
  # `requiredSystemFeatures`. It carries the CPU vendor because the guest's
  # fixed CPU model keeps the host's: AMD and Intel make different runs of
  # the same inputs.
  feature = vendor: "falsum-${vendor}";

  # The cache CI pushes main's guest kernel and initramfs to
  # (.github/workflows/ci.yml).
  cache = "https://semistrict-falsum.cachix.org";
  cacheKey = "semistrict-falsum.cachix.org-1:CiaiDJ7s7ByIRZHsZUPJNF3yxOLmt8bS7NGV2nd2NmI=";
in
{
  options.programs.falsum = {
    enable = lib.mkEnableOption "Falsum, deterministic Linux VMs you can scrub, rewind and fork";

    package = lib.mkOption {
      type = lib.types.package;
      default = falsum;
      description = "The falsum package to install.";
    };

    binaryCache = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Add ${cache} to Nix's substituters. It holds the VM kernel
        and initramfs, and the kernel's debug output, which
        `falsum gdb` fetches the first time it runs; nothing else has it.
      '';
    };

    amdBranchCounterWorkaround = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Set rr's workaround for AMD Zen's branch counter at boot, as
        `sudo falsum pmu enable` does until reboot, so runs can let the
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
        This machine's CPU vendor, to add `falsum-amd` or `falsum-intel`
        to Nix's system features, so derivations that run Falsum in their
        build and name that feature in `requiredSystemFeatures` build
        here. Runs of the same inputs are the same on every host of one
        vendor, and differ between vendors. Set it only where
        `falsum doctor` reports kvm, the CPU and counter time as ok. On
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

    # Falsum finds the PMUs of the host, and on a hybrid Intel CPU the core
    # kind of each CPU, in sysfs (EVENT_SOURCES in
    # crates/falsum-vmm/src/pmu.rs). A Nix build has no /sys, so these go
    # into the sandbox. The entries in /sys/bus/event_source/devices are
    # symlinks to /sys/devices/<pmu>, so the targets go in too. Without
    # them, Falsum refuses a hybrid host and names these paths. The `?`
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
    # the marker `falsum pmu enable` writes (WORKAROUND_MARKER in
    # crates/falsum-core/src/pmu.rs) goes into the sandbox, where Falsum
    # finds it; the `?` lets builds run before the oneshot has made it.
    (lib.mkIf (cfg.enable && cfg.amdBranchCounterWorkaround) {
      boot.kernelModules = [ "msr" ];
      systemd.services.falsum-pmu = {
        description = "Make the AMD branch counter exact for Falsum";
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
      nix.settings.extra-sandbox-paths = [ "/run/falsum?" ];
    })

    # A machine that builds with Falsum runs the self-test of the counter
    # one time at boot, after the workaround, and keeps the verdict in
    # /run/falsum (HOST_SELFTEST in crates/falsum-core/src/pmu.rs). Each
    # Nix build has a new home, so without it, each build runs the
    # self-test again. A build that finds no verdict runs the self-test.
    (lib.mkIf (cfg.enable && cfg.systemFeature != null) {
      systemd.services.falsum-pmu-selftest = {
        description = "Test the branch counter for Falsum";
        wantedBy = [ "multi-user.target" ];
        after = [ "falsum-pmu.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${lib.getExe cfg.package} pmu selftest";
        };
      };
    })
  ];
}
