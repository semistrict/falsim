#!/bin/sh
# Runs one stock Firecracker VM, triggers a mid-boot marker while L2 is booting,
# and keeps L1 alive after Firecracker exits so a rewind hits the same vmcb12
# GPA without L1 poweroff or a second VM clearing KVM's last_vmcb12_gpa cache.
set -eu
export PATH=/bin

/firecracker --no-api --config-file /vm.json || true
echo "L1_VM_ENDED 1"
sleep 1
