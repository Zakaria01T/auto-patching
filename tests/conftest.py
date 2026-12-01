import pytest


@pytest.fixture(autouse=True)
def functional_step_on_host(monkeypatch):
    """The tests run the functional step on the host: their uploads are our own fixtures.

    The API's default is the Docker sandbox (validation/sandbox.py). tests/test_validation_sandbox.py
    turns it back on where it tests the sandbox itself.
    """
    monkeypatch.setenv("VALIDATION_SANDBOX", "off")
