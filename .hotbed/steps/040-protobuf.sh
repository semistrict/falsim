if ! command -v protoc >/dev/null || ! dpkg-query -W -f='${Status}' python3-venv 2>/dev/null | grep 'install ok installed' >/dev/null; then
  sudo apt-get update -q
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-venv protobuf-compiler
fi
python3 -m venv /work/protobuf
/work/protobuf/bin/pip install -q grpcio-tools==1.86.1 grpclib==0.4.9
