"""Shared test setup: put the skill's scripts on sys.path and keep tests offline."""
import os
import sys

import pytest

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "network-doctor", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """No test may touch the network: every HTTP call fails fast and deterministically."""
    import requests

    def _refuse(*_a, **_k):
        raise requests.exceptions.ConnectionError("network disabled in tests")

    monkeypatch.setattr(requests.sessions.Session, "request", _refuse)
