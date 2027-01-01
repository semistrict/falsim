# Pinned Rust nightly + rust-src + bpf-linker + offline aya-ebpf vendor cache
# for EbpfSpec::RustSource compilation and eager #[falsim_test::ebpf] tests.
FALSIM_BPF_TOOLCHAIN=nightly-2026-10-12
FALSIM_BPF_VENDOR_DIR=/work/bpf-vendor
bash tools/install-bpf-toolchain.sh \
  --toolchain "$FALSIM_BPF_TOOLCHAIN" \
  --vendor-dir "$FALSIM_BPF_VENDOR_DIR"

mkdir -p "$HOTBED_ENV_DIR"
cat > "$HOTBED_ENV_DIR/bpf.env" <<EOF
FALSIM_BPF_TOOLCHAIN=$FALSIM_BPF_TOOLCHAIN
FALSIM_BPF_VENDOR_DIR=$FALSIM_BPF_VENDOR_DIR
FALSIM_BPF_LINKER=$(command -v bpf-linker)
EOF
