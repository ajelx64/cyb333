# file: tests/test_package.py
"""The package imports and reports its version."""

import vulntriage


def test_version_is_set():
    """The version string is what pyproject.toml declares."""
    assert vulntriage.__version__ == "0.1.0"
