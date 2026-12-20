# Two pytest tests the plugin marks, for checks.sdk-languages.
import falsum_sdk as falsum


def test_passes():
    assert falsum.always(True, "pytest-holds")


def test_fails():
    assert falsum.always(False, "pytest-fails", "pytest said so")
