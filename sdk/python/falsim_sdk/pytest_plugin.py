# SPDX-License-Identifier: MIT
"""A pytest plugin that marks each test's start and result for Falsim.

Installed from the package it loads by itself; copied, load it with
`pytest -p falsim_sdk.pytest_plugin` or `pytest_plugins` in a conftest.
"""

import pytest

import falsim_sdk

_RESULTS = {
    "passed": falsim_sdk.PASS,
    "failed": falsim_sdk.FAIL,
    "skipped": falsim_sdk.SKIP,
}

# PYTEST_CURRENT_TEST starts with the file relative to pytest's root, which can
# differ from the directory the host SDK was launched in.
root_path = None
collecting_file = None


def pytest_configure(config):
    global root_path
    root_path = config.rootpath


@pytest.hookimpl(hookwrapper=True)
def pytest_make_collect_report(collector):
    # A module can construct a Cluster at import time, before a test runs.
    global collecting_file
    previous = collecting_file
    if isinstance(collector, pytest.File):
        collecting_file = collector.path
    try:
        yield
    finally:
        collecting_file = previous


def pytest_runtest_logstart(nodeid, location):
    falsim_sdk.test_begin(nodeid)


def pytest_runtest_logreport(report):
    # A test ends with its call, or with its setup when that did not pass.
    if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
        falsim_sdk.test_end(
            report.nodeid, _RESULTS.get(report.outcome, falsim_sdk.FAIL)
        )
