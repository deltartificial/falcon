"""Builds the shared library with Zig into the package.

- FALCON_ZIG: the zig binary (default ``zig``).
- FALCON_ZIG_JOBS: passed to zig as ``-j<N>``, the most concurrent jobs.
- FALCON_ZIG_TARGET: the Zig ``-Dtarget`` (default: this machine, baseline CPU); the library is
  named for the target's operating system.
- FALCON_WHEEL_PLATFORM: the platform tag of the wheel (default: this machine's), for a library
  built for another one. Wheels are ``py3-none-<platform>``: ctypes, no Python ABI.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parents[2]
LIBRARIES = ("libfalcon.so", "libfalcon.dylib", "falcon.dll")


def library_name(target):
    system = target.split("-")[1] if target else sys.platform
    if system.startswith("win"):
        return "falcon.dll"
    if system.startswith(("darwin", "macos")):
        return "libfalcon.dylib"
    return "libfalcon.so"


class BuildWithZig(build_py):
    def run(self):
        super().run()
        zig = os.environ.get("FALCON_ZIG", "zig")
        target = os.environ.get("FALCON_ZIG_TARGET", "")
        jobs = os.environ.get("FALCON_ZIG_JOBS", "")
        name = library_name(target)
        package = Path(self.build_lib, "fndsa")
        for stale in LIBRARIES:
            Path(package, stale).unlink(missing_ok=True)
        with tempfile.TemporaryDirectory() as prefix:
            command = [zig, "build", "-Doptimize=ReleaseFast", "-Dcpu=baseline", "--prefix", prefix]
            if target:
                command.append(f"-Dtarget={target}")
            if jobs:
                command.append(f"-j{jobs}")
            subprocess.run(command, cwd=ROOT, check=True)
            folder = "bin" if name == "falcon.dll" else "lib"
            shutil.copy(Path(prefix, folder, name), Path(package, name))


class BinaryDistribution(Distribution):
    def has_ext_modules(self):
        return True


class PlatformWheel(bdist_wheel):
    def get_tag(self):
        platform = os.environ.get("FALCON_WHEEL_PLATFORM") or super().get_tag()[2]
        return "py3", "none", platform


setup(
    cmdclass={"build_py": BuildWithZig, "bdist_wheel": PlatformWheel},
    distclass=BinaryDistribution,
)
