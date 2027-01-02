# A root filesystem for checks.sdk-languages: a program in each of C and Rust
# that makes the Falsim SDK's calls, run one after another by /bin/sdk-demos.
# Each library is built from sdk/ at the repository's root, as a program that
# copies or depends on it would. The store paths they need are copied into the
# root's /nix/store.
{ pkgs }:
let
  sdk = ../../sdk;

  c = pkgs.runCommandCC "sdk-languages-c" { } ''
    mkdir -p $out/bin
    $CC -Wall -Werror -I${sdk}/c ${./demo.c} -o $out/bin/demo-c
  '';

  rust = pkgs.rustPlatform.buildRustPackage {
    pname = "sdk-languages-rust";
    version = "0.1.0";
    src = ../../sdk/rust;
    cargoLock.lockFile = ../../sdk/rust/Cargo.lock;
    postPatch = ''
      mkdir -p src/bin
      cp ${./demo.rs} src/bin/demo-rust.rs
    '';
  };

  demos = pkgs.writeShellScript "sdk-demos" ''
    ${c}/bin/demo-c
    ${rust}/bin/demo-rust
  '';

  closure = pkgs.closureInfo { rootPaths = [ demos ]; };
in
{
  inherit demos;
  root = pkgs.runCommand "falsim-sdk-languages-root" { } ''
    mkdir -p $out/bin $out/nix/store
    while read -r path; do
      cp -a "$path" $out/nix/store/
    done < ${closure}/store-paths
    ln -s ${demos} $out/bin/sdk-demos
  '';
}
