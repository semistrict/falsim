# The Rust builds' shared parts, built with crane rather than nixpkgs'
# buildRustPackage. crane splits a build in two: buildDepsOnly compiles a
# workspace's dependencies against a copy of the source with every crate
# of ours replaced by an empty one, so that derivation changes only with
# Cargo.lock and the manifests, and the package's own build starts from
# its target directory. A change to our sources then compiles our crates
# and nothing else, and CI's cache serves the dependencies.
#
# The workspace's sources, and the arguments its dependency build and its
# package build must agree on, are here, so the files that build the
# packages (nix/falsim.nix and nix/release.nix) cannot drift apart. The
# guest's init stays on buildRustPackage; nix/guest.nix says why.
{ pkgs, crane }:
let
  inherit (pkgs) lib;
  fs = lib.fileset;

  # VERSION, the one place a release's version is written.
  version = lib.fileContents ../VERSION;
  cleanVersion = lib.trim version;

  # Normalize workspace crate versions to "0.0.0" for buildDepsOnly so pure
  # release version bumps (tools/set-version) keep the exact same dependency
  # derivation hash and reuse Cachix instead of recompiling every third-party
  # crate. Third-party crates never depend on workspace crates, so buildPackage
  # still reuses 100% of their compiled artifacts.
  crateDirs = builtins.filter (d: builtins.pathExists (../crates + "/${d}/Cargo.toml")) (
    builtins.attrNames (lib.filterAttrs (_: t: t == "directory") (builtins.readDir ../crates))
  );
  workspaceCrates = map (d: (lib.importTOML (../crates + "/${d}/Cargo.toml")).package.name) crateDirs
    ++ [ (lib.importTOML ../sdk/rust/Cargo.toml).package.name ];

  scrubPackageVersion = builtins.replaceStrings [ "\nversion = \"${cleanVersion}\"\n" ] [ "\nversion = \"0.0.0\"\n" ];
  scrubWorkspaceDeps = builtins.replaceStrings (map (n: "${n} = { version = \"${cleanVersion}\"") workspaceCrates) (
    map (n: "${n} = { version = \"0.0.0\"") workspaceCrates
  );
  scrubCargoToml = path: scrubWorkspaceDeps (scrubPackageVersion (builtins.readFile path));
  scrubCargoLock = builtins.replaceStrings (
    map (n: "name = \"${n}\"\nversion = \"${cleanVersion}\"") workspaceCrates
  ) (map (n: "name = \"${n}\"\nversion = \"0.0.0\"") workspaceCrates);

  stubLibRs = pkgs.writeText "dummy-lib.rs" "";
  stubMainRs = pkgs.writeText "dummy-main.rs" "fn main() {}\n";
  crateStubs =
    prefix: dir:
    lib.optional (builtins.pathExists (dir + "/src/lib.rs")) {
      name = "${prefix}/src/lib.rs";
      path = stubLibRs;
    }
    ++ lib.optional (builtins.pathExists (dir + "/src/main.rs")) {
      name = "${prefix}/src/main.rs";
      path = stubMainRs;
    }
    ++ lib.optional (builtins.pathExists (dir + "/build.rs")) {
      name = "${prefix}/build.rs";
      path = stubMainRs;
    };

  depsManifestFarm = pkgs.linkFarm "falsim-deps-manifests-farm" (
    [
      {
        name = "Cargo.toml";
        path = pkgs.writeText "Cargo.toml" (scrubCargoToml ../Cargo.toml);
      }
      {
        name = "Cargo.lock";
        path = pkgs.writeText "Cargo.lock" (scrubCargoLock (builtins.readFile ../Cargo.lock));
      }
      {
        name = "sdk/rust/Cargo.toml";
        path = pkgs.writeText "sdk-rust-Cargo.toml" (scrubCargoToml ../sdk/rust/Cargo.toml);
      }
    ]
    ++ crateStubs "sdk/rust" ../sdk/rust
    ++ lib.concatMap (
      d:
      let
        dir = ../crates + "/${d}";
      in
      [
        {
          name = "crates/${d}/Cargo.toml";
          path = pkgs.writeText "${d}-Cargo.toml" (scrubCargoToml (dir + "/Cargo.toml"));
        }
      ]
      ++ crateStubs "crates/${d}" dir
    ) crateDirs
  );
  # Materialize regular files (not linkFarm symlinks) directly as dummySrc so
  # buildDepsOnly has zero IFD and stays invariant across pure version bumps.
  depsDummySrc = pkgs.runCommand "falsim-deps-dummy" { } ''
    cp -rL ${depsManifestFarm} $out
  '';

  # buildDepsOnly runs cargo check before cargo build, for crane's clippy
  # and check derivations, which nothing here uses. Skipping it saves a
  # pass over every dependency. Every workspace's arguments carry it.
  skipCheck = {
    cargoCheckCommand = "true";
  };
in
rec {
  # crane over this nixpkgs, and over its static musl package set for the
  # release binary.
  craneLib = crane.mkLib pkgs;
  craneLibStatic = crane.mkLib pkgs.pkgsStatic;

  # Clippy, run by a package's own build rather than a check of its own.
  # cargo runs the workspace's crates, and only those, through
  # clippy-driver, which compiles them as rustc would and lints them on
  # the way, so the dependencies come from the dependency build unchanged
  # and nothing compiles twice. build.warnings fails the build on any
  # warning, rustc's or clippy's, without changing what is compiled, as
  # RUSTFLAGS would.
  clippy = {
    RUSTC_WORKSPACE_WRAPPER = "${pkgs.clippy}/bin/clippy-driver";
    CARGO_BUILD_WARNINGS = "deny";
  };

  # Shared arguments for buildDepsOnly: uses the version-normalized dummy
  # workspace so Cachix hits across pure version bumps without IFD.
  # vendorCargoDeps ignores local workspace entries without a remote source.
  engineDeps = skipCheck // {
    version = "0.0.0";
    strictDeps = true;
    dummySrc = depsDummySrc;
    cargoVendorDir = craneLib.vendorCargoDeps { cargoLock = ../Cargo.lock; };
    cargoBuildExtraArgs = "-p falsim";
  };

  # The engine's workspace without build directories. Only the falsim command
  # is built; it depends on every crate in the workspace.
  engine = skipCheck // {
    inherit version;
    strictDeps = true;
    cargoVendorDir = engineDeps.cargoVendorDir;
    src = fs.toSource {
      root = ../.;
      fileset = fs.unions [
        ../Cargo.toml
        ../Cargo.lock
        ../clippy.toml
        (fs.difference ../crates (fs.maybeMissing ../crates/falsim-init/target))
        # The coverage tests build guest programs with the C SDK.
        ../sdk/c
        ../sdk/rust/Cargo.toml
        ../sdk/rust/src
      ];
    };
    cargoBuildExtraArgs = "-p falsim";
  };
}
