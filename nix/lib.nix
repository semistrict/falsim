# `lib.<system>`: derivations built inside Falsim, with the machine written
# down in the derivation (docs/nix-builds.md).
#
# Both functions take the machine first and a derivation second, and return
# the derivation with its builder running in the VM. The machine lands in
# the derivation as the `falsimFlags` attribute, the options `falsim run`
# takes for one, so the derivation's hash covers the clock, the seed and
# the schedule as it covers the compiler. `falsim build` reads the
# attribute and takes its machine from nowhere else.
#
#   inFalsim { epoch = 1790985600; } pkgs.hello
#
# A `layers` list in the first argument names store layers (`storeLayer`)
# for the VM to mount below the build's own image. It is not part of the
# machine: the layers go into `falsimLayers`, not `falsimFlags`.
#
# A `kernelConfig` string in the first argument is a Kconfig fragment for
# the guest kernel (nix/kernel.nix). The derivation then pins a Falsim
# package with that kernel in `falsimRuntime`.
#
# Import the file with another `pkgs` to take bash, jq and closureInfo
# from that nixpkgs instead of this flake's.
{ pkgs, falsim }:
let
  inherit (pkgs) lib;

  # The CPU vendors a run can be for. The guest's fixed CPU model keeps
  # the host's vendor, so the two make different runs of one derivation.
  vendors = [
    "amd"
    "intel"
  ];

  # The system feature with which a derivation asks for nix-daemon's
  # uid-range sandbox: root of namespaces of its own, with a cgroup it can
  # start containers in.
  uidRange = "uid-range";

  # Whether `drv` asks for the uid-range sandbox, as a NixOS test with
  # containers does. The VM gives `drv`'s builder that sandbox whatever the
  # host's Nix can do, so both routes move the request from the features
  # the host must have to the `falsimSandbox` attribute.
  uidRangeAsked = drv: lib.elem uidRange (drv.drvAttrs.requiredSystemFeatures or [ ]);

  # The features `drv` asks of the host, less uid-range.
  hostFeatures = drv: lib.remove uidRange (drv.drvAttrs.requiredSystemFeatures or [ ]);

  # The machine's arguments, with the defaults of the ones left out.
  machineOf =
    {
      # The VM's wall clock at boot, in seconds since the Unix epoch.
      # Required: falsim's own default is the start of today.
      epoch,
      # Seeds the VM's randomness.
      seed ? 0,
      # The thread schedule; 0 is the unperturbed one.
      schedule ? 0,
      # What moves the VM's clock besides exits: the work done inside the
      # VM, counted by the builder's branch counter ("branches"), or
      # nothing ("exits").
      clock ? "branches",
      # The CPU the VM sees: x86-64-v3 ("v3"), or the same without ERMS and
      # PREFETCHW ("v3-compat"), which every machine that can show v3 can show.
      cpu ? "v3-compat",
      # The CPU vendor of the machines the derivation builds on.
      vendor ? "amd",
      # The CPUs programs in the VM are told it has, and the build's
      # NIX_BUILD_CORES. The VM has one vCPU however many it reports.
      cores ? 1,
      # The VM's memory in MiB. The build directory and the outputs are
      # kept in memory too.
      mem ? 1024,
    }:
    assert lib.assertMsg (builtins.isInt epoch) "falsim: epoch is seconds since the Unix epoch";
    assert lib.assertOneOf "clock" clock [
      "branches"
      "exits"
    ];
    assert lib.assertOneOf "cpu" cpu [
      "v3"
      "v3-compat"
    ];
    assert lib.assertOneOf "vendor" vendor vendors;
    {
      inherit
        epoch
        seed
        schedule
        clock
        cpu
        vendor
        cores
        mem
        ;
    };

  # The script `inFalsim` makes the builder, as a store path of its own: a
  # path into this repository's source would make the whole source an
  # input of every derivation the function rewrites.
  script = builtins.path {
    name = "in-falsim.sh";
    path = ./in-falsim.sh;
  };

  # The machine, the layers and the Falsim package of a function's first
  # argument.
  split = args: {
    machine = machineOf (
      removeAttrs args [
        "layers"
        "kernelConfig"
      ]
    );
    layers = args.layers or [ ];
    pkg =
      if (args.kernelConfig or "") == "" then falsim else falsim.withKernelConfig args.kernelConfig;
  };

  # The layers as `falsim build` reads them, or no attribute at all, so a
  # derivation with no layers keeps the hash it had before layers.
  layersAttr =
    layers:
    lib.optionalAttrs (layers != [ ]) {
      falsimLayers = lib.concatMapStringsSep " " toString layers;
    };

  # A machine as the options `falsim run` takes for one. Every option is
  # written out, so a default that changes in falsim changes no build.
  flagsOf =
    machine:
    lib.concatStringsSep " " [
      "--epoch ${toString machine.epoch}"
      "--seed ${toString machine.seed}"
      "--schedule ${toString machine.schedule}"
      "--cpu ${machine.cpu}"
      "--clock ${machine.clock}"
      "--cores ${toString machine.cores}"
      "--mem ${toString machine.mem}"
    ];
in
{
  # `storeLayer name rootPaths` is an image of the closure of `rootPaths`,
  # packed as `falsim` packs a run's own image. Give it in `layers` to the
  # builds that share the closure: each build then packs only the paths
  # that the layer does not hold. Paths that change often belong in the
  # build's own image, not in a layer that many builds share.
  #
  # A layer is packed by a builder and never fetched from a cache. The
  # builds that mount a layer share its closure, so the builder has those
  # paths for them anyway, and packing the paths costs 2 to 3 s per GiB
  # where a substitute would download a second copy of the closure. Any
  # builder may pack it, a remote one included, so a remote builder that
  # runs the VM can pack the layer from the closure it holds.
  storeLayer =
    name: rootPaths:
    pkgs.runCommand name
      {
        allowSubstitutes = false;
        closure = pkgs.closureInfo { inherit rootPaths; };
      }
      ''
        ${lib.getExe falsim} layer --paths-from "$closure/store-paths" "$out"
      '';

  # The function route: `inFalsim machine drv` is `drv` with a builder that
  # starts the VM inside Nix's sandbox and runs `drv`'s own builder there.
  # The result is an ordinary x86_64-linux derivation, which a stock
  # nix-daemon builds on a machine with the `kvm` and `falsim-<vendor>`
  # system features. Falsim is an input of the derivation, so the hash
  # covers the VM and its guest kernel too.
  inFalsim =
    args: drv:
    let
      inherit (split args) machine layers pkg;

      # Every store path `drv` names, in one file, so the file's closure
      # is the closure `drv`'s builder may read.
      inputs = pkgs.writeText "${drv.name}-inputs" (builtins.toJSON drv.drvAttrs);
      closure = pkgs.closureInfo { rootPaths = [ inputs ]; };
    in
    assert lib.assertMsg (!(drv.drvAttrs ? outputHash)) ''
      inFalsim: ${drv.name} is a fixed-output derivation, which Nix builds with the network, and a build in Falsim has none.
    '';
    lib.overrideDerivation drv (
      _:
      {
        # `drv`'s own builder and arguments become the job the VM runs.
        builder = pkgs.runtimeShell;
        args = [
          script
          (lib.getExe pkg)
          (lib.getExe pkgs.jq)
          "${closure}/store-paths"
          "${inputs}"
          drv.drvAttrs.builder
        ]
        ++ (drv.drvAttrs.args or [ ]);

        # A builder with KVM whose Nix says its CPU is this vendor's
        # (`programs.falsim.systemFeature` in the NixOS module). The VM gives
        # `drv`'s builder the uid-range sandbox, so the host needs no
        # uid-range of its own: `falsimSandbox` asks the VM for the sandbox.
        requiredSystemFeatures = hostFeatures drv ++ [
          "kvm"
          "falsim-${machine.vendor}"
        ];
        ${if uidRangeAsked drv then "falsimSandbox" else null} = uidRange;

        # The machine, and the vendor for `falsim build` to hold the builder
        # to, whatever its Nix says.
        falsimFlags = "${flagsOf machine} --vendor ${machine.vendor}";
        falsimRuntime = toString pkg;
      }
      // layersAttr layers
    );

  # The platform route: `onFalsim machine drv` is `drv` asking for the
  # platform x86_64-falsim-<vendor> in place of x86_64-linux. Nix hands a
  # build for that platform to the program its external-builders setting
  # names, `falsim build --external-builder`, with no sandbox of its own
  # around the VM. `falsimRuntime` pins the Falsim package, including its
  # kernel and initrd. The configured external builder must match. A
  # derivation that asks for uid-range asks the VM for it in
  # `falsimSandbox` instead, as `inFalsim`'s does; other derivations keep
  # their features as they are.
  onFalsim =
    args: drv:
    let
      inherit (split args) machine layers pkg;
    in
    lib.overrideDerivation drv (
      _:
      {
        system = "x86_64-falsim-${machine.vendor}";
        falsimFlags = flagsOf machine;
        falsimRuntime = toString pkg;
        ${if uidRangeAsked drv then "requiredSystemFeatures" else null} = hostFeatures drv;
        ${if uidRangeAsked drv then "falsimSandbox" else null} = uidRange;
      }
      // layersAttr layers
    );
}
