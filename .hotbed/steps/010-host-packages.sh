# What the tests run on the host: cpio, mkfs.erofs, musl-gcc and pytest.
missing() {
  for tool in cpio mkfs.erofs musl-gcc pytest; do
    command -v "$tool" >/dev/null || return 0
  done
  return 1
}

if missing; then
  sudo apt-get update -q
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q cpio erofs-utils musl-tools python3-pytest
fi
