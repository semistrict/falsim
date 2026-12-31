# SPDX-License-Identifier: MIT
"""A pytest plugin that marks each test's start and result for Falsim.

Installed from the package it loads by itself; copied, load it with
`pytest -p falsim_sdk.pytest_plugin` or `pytest_plugins` in a conftest.

Set ``FALSIM_PYTEST_FORK=1`` inside a Falsim guest VM to automatically fan out
collected pytest items into parallel whole-cluster CoW branches via
``POST http://falsim/fork`` so each test runs from the same warm snapshot in
total isolation.
"""

import json
import os
import urllib.error
import urllib.request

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


def _fork_pytest_branches(nodeids):
    base_url = os.environ.get("FALSIM_CONTROL_URL", "http://falsim").rstrip("/")
    req_body = {"branches": list(nodeids)}
    max_workers = os.environ.get("FALSIM_PYTEST_FORK_WORKERS")
    if max_workers:
        req_body["max_workers"] = int(max_workers)
    req = urllib.request.Request(
        f"{base_url}/fork",
        data=json.dumps(req_body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))


def pytest_collection_modifyitems(config, items):
    """When ``FALSIM_PYTEST_FORK=1`` is set inside a Falsim guest VM, fork the
    whole cluster once per collected test item so each branch runs one item."""
    if os.environ.get("FALSIM_PYTEST_FORK") != "1" or len(items) <= 1:
        return
    nodeids = [item.nodeid for item in items]
    res = _fork_pytest_branches(nodeids)
    selected = res.get("branch")
    if not isinstance(selected, str):
        return
    kept = [item for item in items if item.nodeid == selected]
    deselected = [item for item in items if item.nodeid != selected]
    if deselected:
        config.hook.pytest_deselected(items=deselected)
    items[:] = kept
