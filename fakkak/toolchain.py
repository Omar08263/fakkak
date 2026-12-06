"""Toolchain selection. Fakkak's challenges are always x86-64 ELF.

On an x86-64 host we use the native gcc and run binaries directly.
On any other host (e.g. ARM laptops, Android/Termux, ARM cloud boxes) we use the
x86-64 cross compiler and run binaries under qemu-user:
    apt install gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu qemu-user
"""
from __future__ import annotations

import os
import platform
import shutil
from dataclasses import dataclass


@dataclass(frozen=True)
class Toolchain:
    cc: str
    strip: str
    runner: tuple   # prefix used to execute a challenge binary

    def run_cmd(self, binary: str) -> list:
        return [*self.runner, binary]


def detect() -> Toolchain:
    cc = os.environ.get("FAKKAK_CC")
    if platform.machine() in ("x86_64", "AMD64") and not cc:
        return Toolchain("gcc", "strip", ())
    cross = cc or "x86_64-linux-gnu-gcc"
    if not shutil.which(cross):
        raise RuntimeError(
            "No x86-64 compiler found. Install: gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu qemu-user")
    strip = "x86_64-linux-gnu-strip" if shutil.which("x86_64-linux-gnu-strip") else "strip"
    return Toolchain(cross, strip, ("qemu-x86_64", "-L", "/usr/x86_64-linux-gnu"))


TOOLCHAIN = None


def get() -> Toolchain:
    global TOOLCHAIN
    if TOOLCHAIN is None:
        TOOLCHAIN = detect()
    return TOOLCHAIN
