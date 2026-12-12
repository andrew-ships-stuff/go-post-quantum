#!/usr/bin/env python3
"""Choose the next release from commit subjects since the latest SemVer tag."""

import re
import subprocess


VERSION = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def next_tag(tags: list[str], subjects: list[str]) -> str:
    versions = [(tuple(map(int, match.groups())), tag)
                for tag in tags if (match := VERSION.fullmatch(tag))]
    if not versions:
        raise ValueError("No reachable vMAJOR.MINOR.PATCH release tag found")
    (major, minor, patch), _ = max(versions)
    if any(subject.startswith("major:") for subject in subjects):
        return f"v{major + 1}.0.0"
    if any(subject.startswith("minor:") for subject in subjects):
        return f"v{major}.{minor + 1}.0"
    return f"v{major}.{minor}.{patch + 1}"


def main() -> None:
    tags = git("tag", "--merged", "HEAD", "--list", "v*").splitlines()
    versions = [(tuple(map(int, match.groups())), tag)
                for tag in tags if (match := VERSION.fullmatch(tag))]
    if not versions:
        raise SystemExit("No reachable SemVer release tag; create the initial tag manually")
    latest = max(versions)[1]
    subjects = git("log", "--format=%s", f"{latest}..HEAD").splitlines()
    if subjects:
        print(f"tag={next_tag(tags, subjects)}")


if __name__ == "__main__":
    main()
