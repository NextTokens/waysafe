"""Builds one download: the programs, how to start them, and the licences of everything in them.

usage: release.py <target>      x86_64-unknown-linux-musl or x86_64-pc-windows-msvc

It is put into target/dist/. The downloads of a release come from .github/workflows/release.yml:
a program holds the folder names of the computer that built it.
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGET = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
LICENCE = re.compile(r"(licen[cs]e|copying|notice|unlicense|copyright)([-._ ].*)?", re.I)
# Libraries that come without their licence, by the address of their source.
MISSING = {"https://github.com/oxc-project/oxc": "oxc.txt"}

README = """WaySafe {version} for {system}

Finds security flaws in source code, and shows the evidence for each one.
Only check code that you are allowed to check.

START

{start}

GOOD TO KNOW

  A scan without AI needs no key and sends nothing. For Python files it needs Python 3.
  With AI, parts of your code are sent to the AI service that you choose. You add the
  service and its key on the page, under "Models and tests".
  The page needs waysafe-bench for its tests, so leave it in this folder.
  Commands for the terminal: {command} --help

  Manual:  https://github.com/NextTokens/waysafe/blob/v{version}/docs/CONTROL_PAGE.md
  Licence: Apache-2.0, in LICENSE. What others have made is in the folder "licences".
  Built from commit {commit} with {compiler}.
"""
START = {
    "Linux": """  Open a terminal in this folder and enter  ./waysafe ui
  The control page opens in your browser. If it does not, copy the link from the terminal.
  Ctrl-C closes WaySafe.""",
    "Windows": """  Double-click "Start WaySafe". A black window opens, and then the control page in your
  browser. If the page does not open, copy the link from the black window.
  To close WaySafe, close the black window.""",
}
STARTER = """@echo off
title WaySafe
if not exist "%~dp0waysafe.exe" (
  echo Please extract the whole zip file first, and then start WaySafe from the new folder.
  pause
  exit /b 1
)
"%~dp0waysafe.exe" ui || pause
"""


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout.strip()


def libraries(target):
    """What others have made and is part of the programs, without what only builds or tests them."""
    data = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target))
    packages = {package["id"]: package for package in data["packages"]}
    needs = {node["id"]: node["deps"] for node in data["resolve"]["nodes"]}
    found, left = set(), [name for name in data["workspace_members"] if packages[name]["name"] in ("waysafe-cli", "waysafe-bench")]
    while left:
        name = left.pop()
        if name not in found:
            found.add(name)
            left += [other["pkg"] for other in needs[name] if any(kind["kind"] is None for kind in other["dep_kinds"])]
    return sorted((packages[name] for name in found - set(data["workspace_members"])), key=lambda package: (package["name"], package["version"]))


def licences(target):
    """A list of all libraries, and each licence once with the libraries that it is for."""
    names, texts = [], {}
    for package in libraries(target):
        name = f"{package['name']} {package['version']}"
        names.append(f"{name}: {package['license']}, {package['repository'] or 'https://crates.io/crates/' + package['name']}")
        folder = pathlib.Path(package["manifest_path"]).parent
        files = [file for file in sorted(folder.rglob("*")) if file.is_file() and LICENCE.fullmatch(file.name)]
        if not files and package["repository"] not in MISSING:
            sys.exit(f"{name} comes without its licence. Put the text into tools/licences and name it in MISSING.")
        for file in files or [ROOT / "tools/licences" / MISSING[package["repository"]]]:
            text = "\n".join(line.rstrip() for line in file.read_text("utf-8").strip("\n").splitlines())
            texts.setdefault(text, {})[name] = None
    line = "=" * 80
    return "\n".join(names) + "".join(f"\n\n{line}\nFor {', '.join(users)}\n{line}\n\n{text}" for text, users in texts.items()) + "\n"


def main(target):
    if run("git", "status", "--porcelain"):
        sys.exit("There are uncommitted changes.")
    version = re.search(r'^version = "(.+)"', (ROOT / "Cargo.toml").read_text("utf-8"), re.M)[1]
    if os.environ.get("GITHUB_REF_TYPE") == "tag" and os.environ["GITHUB_REF_NAME"] != f"v{version}":
        sys.exit(f"The tag does not fit to version {version}.")
    windows = "windows" in target
    system, ending = ("Windows", ".exe") if windows else ("Linux", "")
    subprocess.run(["cargo", "build", "--release", "--locked", "--target", target, "-p", "waysafe-cli", "-p", "waysafe-bench"], cwd=ROOT, check=True)

    dist = TARGET / "dist"
    folder = dist / "waysafe"
    shutil.rmtree(folder, ignore_errors=True)
    (folder / "licences").mkdir(parents=True)
    for name in ("waysafe", "waysafe-bench"):
        program = TARGET / target / "release" / (name + ending)
        # Both would only run where the right libraries are installed.
        if any(outside in program.read_bytes() for outside in (b"VCRUNTIME140", b"/ld-linux")):
            sys.exit(f"{program} needs libraries of the system.")
        shutil.copy(program, folder)

    def write(name, text):
        (folder / name).write_text(text, "utf-8", newline="\r\n" if windows else "\n")

    write("README.txt", README.format(
        version=version, system=system, start=START[system], command="waysafe" if windows else "./waysafe",
        commit=run("git", "rev-parse", "HEAD"), compiler=" ".join(run("rustc", "--version").split()[:2])))
    if windows:
        write("Start WaySafe.cmd", STARTER)
    write("licences/libraries.txt", licences(target))
    shutil.copy(pathlib.Path(run("rustc", "--print", "sysroot"), "share/doc/rust/COPYRIGHT-library.html"), folder / "licences/rust.html")
    for name in ("LICENSE", "NOTICE"):
        shutil.copy(ROOT / name, folder)
    print(shutil.make_archive(str(dist / f"waysafe-{system.lower()}-x64"), "zip" if windows else "gztar", dist, "waysafe", owner="root", group="root"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
