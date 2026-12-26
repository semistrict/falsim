#!/bin/sh
# The node: two VMs one after the other, each with an image of its own.
set -eu
export PATH=/bin

for vm in 1 2; do
  /firecracker --no-api --config-file /vm.json || true
  echo "L1_VM_ENDED $vm"
done
