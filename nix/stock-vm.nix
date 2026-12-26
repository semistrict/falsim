# A VMM and a guest kernel as their makers publish them: what a test runs
# inside a node with nested KVM to show that neither needs a change for
# Falsim (nested_kvm_x86_stock_linux_uses_the_nodes_sdk). With them the test's
# program for that guest, which a distribution's compiler and libc could build
# for CPUs with AVX: with `noxsave` the guest has none.
{ pkgs }:
let
  firecrackerVersion = "1.19.0";
in
pkgs.runCommand "falsim-stock-vm"
  {
    firecracker = pkgs.fetchurl {
      url = "https://github.com/firecracker-microvm/firecracker/releases/download/v${firecrackerVersion}/firecracker-v${firecrackerVersion}-x86_64.tgz";
      sha256 = "400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a";
    };
    # The guest kernel Firecracker tests itself with.
    vmlinux = pkgs.fetchurl {
      url = "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/x86_64/vmlinux-6.1.155";
      sha256 = "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2";
    };
    nativeBuildInputs = [ pkgs.pkgsStatic.stdenv.cc ];
    meta.platforms = [ "x86_64-linux" ];
  }
  ''
    mkdir $out
    tar -xzf $firecracker
    install -m 555 release-*/firecracker-v${firecrackerVersion}-x86_64 $out/firecracker
    install -m 444 $vmlinux $out/vmlinux
    $CC -O2 -static -Wall -Wextra -Werror -I ${../sdk/c} \
      -o $out/l2_linux_sdk ${../crates/falsim-core/tests/guest/l2_linux_sdk.c}
  ''
