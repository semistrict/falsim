# Use the project's pinned nixpkgs for the same Node major as CI.
mkdir -p "$HOTBED_BIN"
nix build --inputs-from . nixpkgs#nodejs_24 -o /work/falsim-node
nix build --inputs-from . nixpkgs#pnpm_10 -o /work/falsim-pnpm
ln -sfn /work/falsim-node/bin/node "$HOTBED_BIN/node"
ln -sfn /work/falsim-pnpm/bin/pnpm "$HOTBED_BIN/pnpm"
