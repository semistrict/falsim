# What the tests run on the host: cpio, mkfs.erofs and musl-gcc.
missing=0
for tool in cpio mkfs.erofs musl-gcc; do
  if ! command -v "$tool" >/dev/null; then
    missing=1
  fi
done

if [ "$missing" -eq 1 ]; then
  sudo apt-get update -q
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q cpio erofs-utils musl-tools
fi
