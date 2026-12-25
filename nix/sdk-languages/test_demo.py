# Two pytest tests the plugin marks, for checks.sdk-languages.
import falsim_sdk as falsim


def test_passes():
    assert falsim.always(True, "pytest-holds")


def test_fails():
    assert falsim.always(False, "pytest-fails", "pytest said so")
