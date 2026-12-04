"""Builds the shared library with Zig into the package (FALCON_ZIG: the zig binary)."""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parents[2]
LIBRARY = {"darwin": "libfalcon.dylib", "win32": "falcon.dll"}.get(sys.platform, "libfalcon.so")


class BuildWithZig(build_py):
    def run(self):
        super().run()
        zig = os.environ.get("FALCON_ZIG", "zig")
        with tempfile.TemporaryDirectory() as prefix:
            command = [zig, "build", "-Doptimize=ReleaseFast", "-Dcpu=baseline", "--prefix", prefix]
            subprocess.run(command, cwd=ROOT, check=True)
            folder = "bin" if sys.platform == "win32" else "lib"
            shutil.copy(Path(prefix, folder, LIBRARY), Path(self.build_lib, "fndsa", LIBRARY))


class BinaryDistribution(Distribution):
    def has_ext_modules(self):
        return True


setup(cmdclass={"build_py": BuildWithZig}, distclass=BinaryDistribution)
