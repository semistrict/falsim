#!/bin/sh
set -eu

# Verify /data mounted cleanly (proving arm_after_mount kept io_error_ppm
# disarmed during falsim-init mount_disk on both initial boot and fast restart).
if ! grep -q ' /data ' /proc/mounts; then
    echo "MOUNT_MISSING"
    exit 2
fi
echo "MOUNT_OK"

# When fail_writes_only is active, direct reads from /dev/vda still succeed.
dd if=/dev/vda of=/dev/null bs=4096 count=1 iflag=direct 2>/dev/null
echo "DIRECT_READ_OK"

# Post-mount direct write must fail with EIO once DiskMounted armed io_error_ppm.
if dd if=/dev/zero of=/data/probe.bin bs=4096 count=1 oflag=direct 2>/dev/null; then
    echo "WORKLOAD_EIO_MISSED"
    exit 3
fi
echo "WORKLOAD_EIO_OK"

# Stay alive long enough for a scheduled crash + fast restart.
sleep 5
