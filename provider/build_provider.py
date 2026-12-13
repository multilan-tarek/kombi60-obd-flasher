"""Build the owned PE32 runner; no proprietary WinKFP code or data is linked."""

import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ARGUMENT_BYTES = {
    "GetStdHandle": 4,
    "SetUnhandledExceptionFilter": 4,
    "CreateFileA": 28,
    "CreateFileW": 28,
    "WriteFile": 20,
    "ExitProcess": 4,
    "ReadFile": 20,
    "CloseHandle": 4,
    "LoadLibraryExA": 12,
    "GetLastError": 0,
    "VirtualProtect": 16,
    "GetProcAddress": 8,
    "SetCurrentDirectoryA": 4,
    "LoadLibraryExW": 12,
    "SetCurrentDirectoryW": 4,
}


def build():
    clang = os.environ.get("CLANG") or shutil.which("clang")
    linker = os.environ.get("LLD_LINK") or shutil.which("lld-link")
    if not clang or not linker:
        raise RuntimeError("Building the provider runner requires LLVM Clang and lld-link")
    subprocess.run(
        [linker, "/lib", "/def:provider_kernel32.def", "/machine:x86", "/out:provider_kernel32.lib"],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(
        [
            clang,
            "-target",
            "i686-pc-windows-msvc",
            "-fno-stack-protector",
            "-fno-builtin",
            "-nostdlib",
            "-O1",
            "-c",
            "provider_runner.c",
            "-o",
            "provider_runner.obj",
        ],
        cwd=ROOT,
        check=True,
    )
    command = [
        linker,
        "/entry:mainCRTStartup",
        "/subsystem:console",
        "/nodefaultlib",
        "/machine:x86",
        "/base:0x10000000",
        "/out:provider_runner.exe",
        "provider_runner.obj",
        "provider_kernel32.lib",
    ]
    command.extend(f"/alternatename:__imp__{name}@{size}=__imp__{name}" for name, size in ARGUMENT_BYTES.items())
    subprocess.run(command, cwd=ROOT, check=True)
    shutil.copy2(ROOT / "provider_runner.exe", ROOT.parent / "src/provider_runner.exe")


if __name__ == "__main__":
    build()
