# SPDX-License-Identifier: MIT
"""A pytest plugin that marks each test's start and result for Falsim.

Installed from the package it loads by itself; copied, load it with
`pytest -p falsim_sdk.pytest_plugin` or `pytest_plugins` in a conftest.
"""

import falsim_sdk

_RESULTS = {
    "passed": falsim_sdk.PASS,
    "failed": falsim_sdk.FAIL,
    "skipped": falsim_sdk.SKIP,
}


def pytest_runtest_logstart(nodeid, location):
    falsim_sdk.test_begin(nodeid)


def pytest_runtest_logreport(report):
    # A test ends with its call, or with its setup when that did not pass.
    if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
        falsim_sdk.test_end(
            report.nodeid, _RESULTS.get(report.outcome, falsim_sdk.FAIL)
        )
