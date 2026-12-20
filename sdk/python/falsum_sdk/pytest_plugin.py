# SPDX-License-Identifier: MIT
"""A pytest plugin that marks each test's start and result for Falsum.

Installed from the package it loads by itself; copied, load it with
`pytest -p falsum_sdk.pytest_plugin` or `pytest_plugins` in a conftest.
"""

import falsum_sdk

_RESULTS = {
    "passed": falsum_sdk.PASS,
    "failed": falsum_sdk.FAIL,
    "skipped": falsum_sdk.SKIP,
}


def pytest_runtest_logstart(nodeid, location):
    falsum_sdk.test_begin(nodeid)


def pytest_runtest_logreport(report):
    # A test ends with its call, or with its setup when that did not pass.
    if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
        falsum_sdk.test_end(
            report.nodeid, _RESULTS.get(report.outcome, falsum_sdk.FAIL)
        )
