#!/usr/bin/env python3
"""Check KVM as the runner user before enabling VM tests."""

import errno
import fcntl
import os
import platform
import subprocess

# Linux UAPI, include/uapi/linux/kvm.h. Ubuntu 24.04 predates KVM_CAP_ARM_EL2.
KVM_GET_API_VERSION = 0xAE00
KVM_CREATE_VM = 0xAE01
KVM_CHECK_EXTENSION = 0xAE03
KVM_CAP_ARM_EL2 = 240


def probe(arm64: bool) -> bool:
    if os.path.exists("/dev/kvm") and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        subprocess.run(["sudo", "chmod", "a+rw", "/dev/kvm"], check=True)

    try:
        with open("/dev/kvm", "r+b", buffering=0) as kvm:
            version = fcntl.ioctl(kvm, KVM_GET_API_VERSION)
            if version != 12:
                raise RuntimeError(f"Unexpected KVM API version {version}")
            os.close(fcntl.ioctl(kvm, KVM_CREATE_VM, 0))
            print("KVM_CREATE_VM succeeded")
            if arm64:
                el2 = fcntl.ioctl(kvm, KVM_CHECK_EXTENSION, KVM_CAP_ARM_EL2)
                print(f"Nested virtualization (KVM_CAP_ARM_EL2) = {el2}")
            return True
    except OSError as error:
        # x86 runners require KVM. Permission and resource errors on either
        # architecture are CI failures, even on runners without nested EL2.
        if not arm64 or error.errno not in (errno.ENOENT, errno.ENODEV, errno.ENXIO, errno.EOPNOTSUPP):
            raise
        print(f"::notice::ARM64 KVM unavailable ({error}). VM and nested VM tests cannot run.")
        return False


if __name__ == "__main__":
    available = probe(platform.machine() == "aarch64")
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print(f"available={str(available).lower()}", file=output)
