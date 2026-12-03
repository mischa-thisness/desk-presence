#!/usr/bin/env python3
"""Keep every copy of the DeskPresence release number equal to the VERSION file.

VERSION (repository root) is the single source of truth. The .NET daemon reads it at build time
(DeskPresenceService.csproj); the other components cannot, so they carry a copy that this script checks:

    python3 scripts/check-version.py              # exit 1 and list every copy that differs (CI runs this)
    python3 scripts/check-version.py --set 1.3.0  # write 1.3.0 to VERSION and every copy, bump the build numbers

--set also raises the Android versionCode and the macOS CFBundleVersion by one, because the stores and the OS
compare those integers, not the version string. Add a CHANGELOG.md section for the new version afterwards.
Standard library only.
"""
import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")

# (path, regex with exactly one group around the version string). Each pattern must match exactly once.
COPIES = [
    ("mcp/desk_presence_mcp.py", r'^SERVER_VERSION = "(\d+\.\d+\.\d+)"'),
    ("mcp/desk_presence_mcp.py", r"Server for DeskPresence \(v(\d+\.\d+\.\d+)\)\."),
    ("windows/DeskPresenceService/AgentServer.cs", r'public const string ServerVersion = "(\d+\.\d+\.\d+)";'),
    ("macos/Sources/DeskPresenceAgentServer.swift", r'static let serverVersion = "(\d+\.\d+\.\d+)"'),
    ("macos/Info.plist", r"<key>CFBundleShortVersionString</key>\s*<string>(\d+\.\d+\.\d+)</string>"),
    ("android/AndroidManifest.xml", r'android:versionName="(\d+\.\d+\.\d+)"'),
    ("windows/DeskPresenceCP/DeskPresenceCP.rc", r'#define DP_VERSION_STRING "(\d+\.\d+\.\d+)"'),
    ("README.md", r"^# DeskPresence .*\(v(\d+\.\d+\.\d+)\)\s*$"),
    ("llms.txt", r"^# DeskPresence .*\(v(\d+\.\d+\.\d+)\)\s*$"),
    ("mcp/README.md", r"^# MCP & AI Agent Integration \(`desk-presence` v(\d+\.\d+\.\d+)\)\s*$"),
]
RC_PATH = "windows/DeskPresenceCP/DeskPresenceCP.rc"
RC_PARTS = ("MAJOR", "MINOR", "PATCH")
BUILD_NUMBERS = [
    ("android/AndroidManifest.xml", r'android:versionCode="(\d+)"'),
    ("macos/Info.plist", r"<key>CFBundleVersion</key>\s*<string>(\d+)</string>"),
]


def read(rel: str) -> str:
    # newline="" keeps CRLF/LF exactly as checked out, so --set does not rewrite line endings.
    with open(ROOT / rel, encoding="utf-8", newline="") as f:
        return f.read()


def write(rel: str, text: str) -> None:
    with open(ROOT / rel, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def read_version() -> str:
    return read("VERSION").strip()


def find_one(rel: str, pattern: str, text: str):
    matches = list(re.finditer(pattern, text, re.M))
    if len(matches) != 1:
        raise SystemExit(f"{rel}: expected exactly one match for {pattern!r}, found {len(matches)}")
    return matches[0]


def check(version: str) -> list:
    problems = []
    if not SEMVER.match(version):
        problems.append(f"VERSION: {version!r} is not MAJOR.MINOR.PATCH")
        return problems
    for rel, pattern in COPIES:
        found = find_one(rel, pattern, read(rel)).group(1)
        if found != version:
            problems.append(f"{rel}: {found} (VERSION says {version})")
    rc = read(RC_PATH)
    for part, want in zip(RC_PARTS, version.split(".")):
        found = find_one(RC_PATH, rf"#define DP_VERSION_{part} (\d+)", rc).group(1)
        if found != want:
            problems.append(f"{RC_PATH}: DP_VERSION_{part} {found} (VERSION says {want})")
    if not re.search(rf"^## \[{re.escape(version)}\]", read("CHANGELOG.md"), re.M):
        problems.append(f"CHANGELOG.md: no '## [{version}]' section")
    return problems


def set_version(new: str) -> None:
    if not SEMVER.match(new):
        raise SystemExit(f"--set: {new!r} is not MAJOR.MINOR.PATCH")
    vpath = ROOT / "VERSION"
    old_text = vpath.read_text(encoding="utf-8")
    vpath.write_text(new + ("\r\n" if old_text.endswith("\r\n") else "\n"), encoding="utf-8", newline="")
    edits = {}
    for rel, pattern in COPIES:
        text = edits.get(rel, read(rel))
        m = find_one(rel, pattern, text)
        edits[rel] = text[:m.start(1)] + new + text[m.end(1):]
    rc = edits[RC_PATH]
    for part, value in zip(RC_PARTS, new.split(".")):
        m = find_one(RC_PATH, rf"#define DP_VERSION_{part} (\d+)", rc)
        rc = rc[:m.start(1)] + value + rc[m.end(1):]
    edits[RC_PATH] = rc
    for rel, pattern in BUILD_NUMBERS:
        text = edits.get(rel, read(rel))
        m = find_one(rel, pattern, text)
        edits[rel] = text[:m.start(1)] + str(int(m.group(1)) + 1) + text[m.end(1):]
    for rel, text in edits.items():
        write(rel, text)
    print(f"Set version {new} in VERSION and {len(edits)} files; add a '## [{new}]' section to CHANGELOG.md.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Check or set the DeskPresence release number")
    parser.add_argument("--set", metavar="X.Y.Z", help="write a new version to VERSION and every copy")
    args = parser.parse_args()
    if args.set:
        set_version(args.set)
        return 0
    version = read_version()
    problems = check(version)
    if problems:
        print(f"Version drift against VERSION ({version}):")
        for p in problems:
            print(f"  {p}")
        print("Update the copies with: python3 scripts/check-version.py --set <version>; add CHANGELOG.md sections by hand.")
        return 1
    print(f"All release-number copies match VERSION ({version}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
