import subprocess
from tempfile import TemporaryDirectory

import pretend
import pytest
from packaging.version import Version

import pip_audit._virtual_env as _virtual_env
from pip_audit import _subprocess
from pip_audit._virtual_env import VirtualEnv, VirtualEnvError


@pytest.mark.online
def test_virtual_env():
    with TemporaryDirectory() as ve_dir:
        ve = VirtualEnv(["flask==2.0.1"])
        ve.create(ve_dir)
        packages = list(ve.installed_packages)
    assert ("Flask", Version("2.0.1")) in packages


def test_virtual_env_incorrect_usage():
    ve = VirtualEnv(["flask==2.0.1"])

    with pytest.raises(VirtualEnvError):
        list(ve.installed_packages)


@pytest.mark.parametrize(
    ("stderr", "expected_detail"),
    [
        ("", None),
        (
            "ERROR: No matching distribution found for flask==2.0.1\n",
            "No matching distribution found",
        ),
    ],
)
def test_virtual_env_failed_package_installation(monkeypatch, stderr, expected_detail):
    original_run = _subprocess.run

    def run_mock(args, **kwargs):
        if "flask==2.0.1" in args:
            raise _subprocess.CalledProcessError("barf", stderr=stderr)
        # If it's not the package installation command, then call the original run
        return original_run(args, **kwargs)

    monkeypatch.setattr(_virtual_env, "run", run_mock)

    with TemporaryDirectory() as ve_dir:
        ve = VirtualEnv(["flask==2.0.1"])
        with pytest.raises(VirtualEnvError, match=r"^Failed to install packages:") as exc_info:
            ve.create(ve_dir)
        if expected_detail is not None:
            assert expected_detail in str(exc_info.value)


@pytest.mark.parametrize(
    ("stderr", "expected_detail"),
    [("", None), ("ERROR: Failed upgrading pip\n", "Failed upgrading pip")],
)
def test_virtual_env_failed_pip_upgrade(monkeypatch, stderr, expected_detail):
    original_run = _subprocess.run

    def run_mock(args, **kwargs):
        # We have to be a bit more specific than usual here because the `EnvBuilder` invokes
        # `ensurepip` with similar looking arguments and we DON'T want to mock that call.
        if {"install", "--upgrade", "pip"}.issubset(set(args)):
            raise _subprocess.CalledProcessError("barf", stderr=stderr)
        # If it's not a call to upgrade pip, then call the original run
        return original_run(args, **kwargs)

    monkeypatch.setattr(_virtual_env, "run", run_mock)

    with TemporaryDirectory() as ve_dir:
        ve = VirtualEnv(["flask==2.0.1"])
        with pytest.raises(VirtualEnvError, match=r"^Failed to upgrade `pip`:") as exc_info:
            ve.create(ve_dir)
        if expected_detail is not None:
            assert expected_detail in str(exc_info.value)


def test_virtual_env_failed_permission_error(monkeypatch):
    """
    This is a mocked test for GH#732, which is really caused by a user's
    default `$TMPDIR` having the `noexec` flag set. We have no easy way
    to unit test this, so we hopefully replicate its effect with a monkeypatch.
    """

    monkeypatch.setattr(subprocess, "run", pretend.raiser(PermissionError))
    with TemporaryDirectory() as ve_dir:
        ve = VirtualEnv(["flask==2.0.1"])
        with pytest.raises(VirtualEnvError, match=r"^Couldn't execute in a temporary directory .+"):
            ve.create(ve_dir)
