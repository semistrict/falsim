# `nix run .#bench -- ...`: tools/bench.py with GNU time and taskset on
# PATH and the benchmark inputs (nix/bench) passed as its
# --inputs. Nix stays the host's own: `falsim nix` asks it to evaluate and
# realise, as it does for anyone.
{ pkgs, inputs }:
let
  src = pkgs.lib.fileset.toSource {
    root = ../..;
    fileset = pkgs.lib.fileset.unions [
      ../../tools/bench.py
      ../../tools/bench_stress.py
      ../../tools/stress
      ../../sdk/python/falsim
    ];
  };
in
pkgs.writeShellApplication {
  name = "falsim-bench";
  runtimeInputs = [
    pkgs.python3
    pkgs.time
    pkgs.util-linux
    pkgs.erofs-utils
  ];
  text = ''
    exec python3 ${src}/tools/bench.py --inputs ${inputs} "$@"
  '';
}
