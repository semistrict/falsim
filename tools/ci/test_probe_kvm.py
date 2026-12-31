"""Exercise the runner capability decision without requiring /dev/kvm."""

import errno
import unittest
from unittest.mock import call, mock_open, patch

from tools.ci import probe_kvm


@patch("tools.ci.probe_kvm.os.path.exists", return_value=False)
class ProbeTests(unittest.TestCase):
    def setUp(self):
        # Keep simulated GitHub Actions notices out of the workflow log.
        self.enterContext(patch("builtins.print"))

    def test_missing_device_is_optional_only_on_arm(self, _exists):
        with patch("builtins.open", side_effect=FileNotFoundError(errno.ENOENT, "no KVM")):
            self.assertFalse(probe_kvm.probe(arm64=True))
            with self.assertRaises(FileNotFoundError):
                probe_kvm.probe(arm64=False)

    def test_device_node_alone_does_not_enable_vm_tests(self, _exists):
        with patch("builtins.open", mock_open()), patch(
            "fcntl.ioctl", side_effect=[12, OSError(errno.ENODEV, "no virtualization")]
        ):
            self.assertFalse(probe_kvm.probe(arm64=True))

    def test_permission_errors_fail_the_job(self, _exists):
        with patch("builtins.open", side_effect=PermissionError(errno.EACCES, "permission denied")):
            with self.assertRaises(PermissionError):
                probe_kvm.probe(arm64=True)

    def test_arm_vm_tests_run_without_nested_el2(self, _exists):
        device = mock_open()
        with patch("builtins.open", device), patch("os.close") as close, patch(
            "fcntl.ioctl", side_effect=[12, 42, 0]
        ) as ioctl:
            self.assertTrue(probe_kvm.probe(arm64=True))
            close.assert_called_once_with(42)
            kvm = device.return_value
            self.assertEqual(ioctl.call_args_list, [
                call(kvm, probe_kvm.KVM_GET_API_VERSION),
                call(kvm, probe_kvm.KVM_CREATE_VM, 0),
                call(kvm, probe_kvm.KVM_CHECK_EXTENSION, probe_kvm.KVM_CAP_ARM_EL2),
            ])
