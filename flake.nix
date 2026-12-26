{
  description = "Falsim: deterministic Linux VMs and multi-node clusters you can replay, branch, and test";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Rust builds whose dependencies are a derivation of their own
    # (nix/crane.nix). It takes nixpkgs from its caller, so it has no
    # nixpkgs input to follow.
    crane.url = "github:ipetkov/crane";
    # Any version of any nixpkgs package from one input, fetched only when
    # used: `falsim gdb` needs a newer gdb than nixpkgs above ships.
    multiverse.url = "github:fzakaria/nixpkgs-multiverse";
  };

  # Wiring only. Everything this repository builds lives in its own file
  # under nix/, so a flake output here is one line and its definition is one
  # file over there.
  outputs =
    {
      self,
      nixpkgs,
      crane,
      multiverse,
    }:
    let
      # Supported host platforms: Linux KVM (x86_64 and aarch64) and macOS
      # Apple Silicon (Hypervisor.framework).
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);

      # The commit the packages are built from, for `falsim --version` and
      # the manifests of the runs it records: 12 hex digits, marked dirty
      # for a tree with uncommitted changes, and null outside git.
      commit =
        if self ? rev then
          builtins.substring 0 12 self.rev
        else if self ? dirtyRev then
          "${builtins.substring 0 12 self.dirtyRev}-dirty"
        else
          null;

      # Everything a system's outputs share, built once per system.
      per =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          isLinux = pkgs.stdenv.hostPlatform.isLinux;
          isX86Linux = system == "x86_64-linux";
          rust = import ./nix/crane.nix { inherit pkgs crane; };
          kernel = import ./nix/kernel.nix { inherit pkgs; };
          guest = import ./nix/guest.nix { inherit pkgs; };
          nixseparatedebuginfod2 = if isLinux then pkgs.nixseparatedebuginfod2 else null;
          # gdb 17 or later, which finds thread-local variables itself
          # where `falsim gdb`'s stub lists the libraries: Hydra's build on
          # x86_64-linux, pkgs.gdb on aarch64-linux, and null on darwin.
          gdb =
            if isX86Linux then
              multiverse.multiverse.${system}.fast.version "gdb" "17.2"
            else if isLinux then
              pkgs.gdb
            else
              null;
          falsim = import ./nix/falsim.nix {
            inherit
              pkgs
              rust
              kernel
              guest
              nixseparatedebuginfod2
              gdb
              commit
              ;
          };
        in
        {
          inherit
            pkgs
            isLinux
            isX86Linux
            rust
            kernel
            guest
            nixseparatedebuginfod2
            gdb
            falsim
            ;
          release =
            if isLinux then
              import ./nix/release.nix {
                inherit
                  pkgs
                  rust
                  kernel
                  guest
                  nixseparatedebuginfod2
                  commit
                  ;
              }
            else
              null;
          releaseDebug = if isLinux then import ./nix/release-debug.nix { inherit pkgs kernel; } else null;
          examples = import ./nix/examples.nix { inherit pkgs; };
          quorum = import ./nix/quorum.nix { inherit pkgs; };
          cassandra6 = import ./nix/cassandra6.nix { inherit pkgs; };
          benchInputs = if isLinux then import ./nix/bench { inherit pkgs; } else null;
        };
    in
    {
      packages = forAllSystems (
        system:
        let
          p = per system;
        in
        {
          # the falsim command with its guest (nix/falsim.nix)
          falsim = p.falsim;
          default = p.falsim;

          # the guest kernel with the Falsim platform (nix/kernel.nix)
          kernel = p.kernel;

          # the same kernel's DWARF, by build ID, for `falsim gdb`
          kernel-debug = p.kernel.debug;

          # the guest's init, initramfs, and universal libvoidstar.so shim (nix/guest.nix)
          init = p.guest.init;
          initrd = p.guest.initrd;
          libvoidstar = p.guest.libvoidstar;

          # the tutorials' flaky thread pool (nix/examples.nix)
          mylib = p.examples.mylib;

          # the dining philosophers, a deadlock (nix/examples.nix)
          philosophers = p.examples.philosophers;

          # two tellers losing a deposit, a lost update (nix/examples.nix)
          bank = p.examples.bank;

          # two threads losing a hit with no system call between read and
          # store, reached only with a schedule point (nix/examples.nix)
          counter = p.examples.counter;

          # bank as a JUnit 5 suite marked with the Falsim SDK's extension
          # (nix/examples.nix)
          bank-java = p.examples.bank-java;

          # a config read while it is rewritten, a file race between
          # processes (nix/examples.nix)
          config-reload = p.examples.config-reload;

          # a parent waiting on a signal that already came, a lost wakeup
          # (nix/examples.nix)
          waiter = p.examples.waiter;

          # a test that expects a HashSet's order, decided by the seed
          # (nix/examples.nix)
          hash-order = p.examples.hash-order;

          # a pkg-config file whose Requires order is decided by Python's
          # hash seed (nix/examples.nix)
          tiles = p.examples.tiles;

          # a plugin index in the order its directory lists, decided by
          # the directory order (nix/examples.nix)
          plugins = p.examples.plugins;

          # a program stamped with a random id and the time of its build,
          # another on every build outside Falsim (nix/examples.nix)
          stamp = p.examples.stamp;

          # Apache Cassandra 6.0-alpha2 with CEP-15 Accord transactions
          # (nix/cassandra6.nix)
          cassandra6 = p.cassandra6;
        }
        // nixpkgs.lib.optionalAttrs p.isLinux {
          # the command's release asset, for people without Nix
          # (nix/release.nix)
          release = p.release;

          # the kernel's debug symbols and sources for `falsim gdb`, a
          # release asset next to the command's (nix/release-debug.nix)
          release-debug = p.releaseDebug;

          # the debuginfod server `falsim gdb` starts
          debuginfod = p.nixseparatedebuginfod2;

          # the programs and data tools/bench.py measures every build
          # against (nix/bench)
          bench-inputs = p.benchInputs;

          # a replicated key-value store with bugs planted in it, with its
          # edges counted in Falsim's coverage region, and without, for
          # tools/explore_bench.py (nix/quorum.nix)
          quorum = p.quorum.quorum;
          quorum-plain = p.quorum.quorum-plain;
        }
        // nixpkgs.lib.optionalAttrs p.isX86Linux {
          # an unpatched VMM and guest kernel, which a test runs inside a
          # node (nix/stock-vm.nix)
          stock-vm = import ./nix/stock-vm.nix { inherit (p) pkgs; };
        }
      );

      apps = forAllSystems (
        system:
        let
          p = per system;
        in
        {
          default = {
            type = "app";
            program = "${p.falsim}/bin/falsim";
          };
        }
        // nixpkgs.lib.optionalAttrs p.isLinux {
          # `nix run .#bench -- ...`: tools/bench.py with its tools on
          # PATH and the inputs built (nix/bench/app.nix)
          bench = {
            type = "app";
            program = "${
              import ./nix/bench/app.nix {
                inherit (p) pkgs;
                inputs = p.benchInputs;
              }
            }/bin/falsim-bench";
          };
        }
      );

      checks = forAllSystems (
        system:
        let
          p = per system;
        in
        (nixpkgs.lib.optionalAttrs p.isX86Linux (
          import ./nix/checks.nix {
            inherit (p)
              pkgs
              falsim
              kernel
              guest
              gdb
              ;
            module = self.nixosModules.default;
            falsimLib = self.lib.${system};
          }
        ))

        # The tutorials' examples (nix/examples.nix) have tests that fail
        # under some interleavings or seeds on purpose, for Falsim to find,
        # so their checks build them with those tests off.
        // {
          formatting = self.formatter.${system}.check self;
        }
        // nixpkgs.lib.mapAttrs' (
          name: drv:
          nixpkgs.lib.nameValuePair "package-${name}" (
            if p.examples ? ${name} then drv.overrideAttrs { doCheck = false; } else drv
          )
        ) self.packages.${system}
      );

      devShells = forAllSystems (
        system:
        let
          p = per system;
        in
        import ./nix/dev-shells.nix {
          inherit (p)
            pkgs
            kernel
            guest
            nixseparatedebuginfod2
            gdb
            ;
        }
      );

      # `lib.<system>.inFalsim { epoch = 1790985600; } drv`: any derivation
      # with its builder running inside Falsim, and the clock, the seed and
      # the schedule among its attributes; `onFalsim` asks Nix for the
      # platform instead (nix/lib.nix)
      lib = forAllSystems (
        system:
        let
          p = per system;
        in
        import ./nix/lib.nix { inherit (p) pkgs falsim; }
      );

      # `programs.falsim` for NixOS (nix/module.nix)
      nixosModules.default = import ./nix/module.nix {
        falsim = self.packages.x86_64-linux.default;
      };

      # For a NixOS system that a derivation boots with `falsimBoot`
      # (nix/nixos-boot.nix)
      nixosModules.falsimBoot = ./nix/nixos-boot.nix;

      formatter = forAllSystems (
        system: import ./nix/formatter.nix { pkgs = nixpkgs.legacyPackages.${system}; }
      );
    };
}
