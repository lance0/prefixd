#!/usr/bin/env python3
"""Classify pull request paths for CI fast paths and formal model checks."""

import argparse
import os
import subprocess
import tempfile
from pathlib import PurePosixPath

DOC_FILES = {
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "FEATURES.md",
    "README.md",
    "ROADMAP.md",
    "SECURITY.md",
    "lab/README.md",
}
FORMAL_FILES = {
    "justfile",
    ".github/workflows/ci.yml",
    "scripts/ci-docs-scope.py",
}
IMAGE_SUFFIXES = {".gif", ".jpeg", ".jpg", ".png", ".svg", ".webp"}


def docs_path(name):
    path = PurePosixPath(os.fsdecode(name))
    if path.suffix == ".md" and path.parts[0] in ("docs", "changelog.d"):
        return True
    return path.as_posix() in DOC_FILES or (
        path.parts[:2] == ("docs", "images") and path.suffix in IMAGE_SUFFIXES
    )


def formal_path(name):
    path = PurePosixPath(os.fsdecode(name))
    return (bool(path.parts) and path.parts[0] == "formal") or path.as_posix() in FORMAL_FILES


def changed_paths(base, head):
    # Disable rename detection so a moved file still counts under both paths.
    changed = subprocess.check_output(
        ["git", "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}", "--"],
        stderr=subprocess.PIPE,
    ).split(b"\0")
    if changed[-1] != b"":
        raise ValueError("git diff did not terminate its path list")
    return changed[:-1]


def docs_only(base, head):
    paths = changed_paths(base, head)
    return bool(paths) and all(docs_path(path) for path in paths)


def needs_formal(base, head):
    paths = changed_paths(base, head)
    return not paths or any(formal_path(path) for path in paths)


def self_test():
    from pathlib import Path

    # Git hooks export repository paths; the fixture must never inherit them.
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        del os.environ[name]

    for name, expected in [
        (b"README.md", True),
        (b"docs/adr/new.md", True),
        (b"docs/images/new.svg", True),
        (b"docs/new\nline.md", True),
        (b"lab/README.md", True),
        (b"changelog.d/fixed-a.md", True),
        (b"changelog.d/script.py", False),
        (b"README.md\nsrc/main.rs", False),
        (b"src/main.rs", False),
        (b"docs/example.rs", False),
        (b"docs/images/script.py", False),
        (b"scripts/check.py", False),
        (b".github/workflows/ci.yml", False),
        (b"NEW.md", False),
    ]:
        assert docs_path(name) == expected, name

    for name, expected in [
        (b"formal/tlc.sh", True),
        (b"formal/leases/Leases.tla", True),
        (b"formal/open-attacks/check.sh", True),
        (b"formal/rule-ownership/README.md", True),
        (b"formal/new\nline.tla", True),
        (b"justfile", True),
        (b".github/workflows/ci.yml", True),
        (b"scripts/ci-docs-scope.py", True),
        (b"formal-notes.md", False),
        (b"justfile.bak", False),
        (b".github/workflows/release.yml", False),
        (b"scripts/test-gobgp.sh", False),
        (b"docs/adr/042-controller-fence.md", False),
        (b"src/main.rs", False),
    ]:
        assert formal_path(name) == expected, name

    with tempfile.TemporaryDirectory() as directory:

        def git(*args):
            return (
                subprocess.check_output(["git", "-C", directory, *args], stderr=subprocess.DEVNULL)
                .decode()
                .strip()
            )

        def commit():
            git("add", "-A")
            git(
                "-c",
                "user.name=Scope test",
                "-c",
                "user.email=scope@example.invalid",
                "commit",
                "-qm",
                "fixture",
            )
            return git("rev-parse", "HEAD")

        git("init", "-q")
        root = Path(directory)
        (root / "README.md").write_text("base\n")
        (root / "main.rs").write_text("base\n")
        (root / "formal").mkdir()
        (root / "formal/model.tla").write_text("base\n")
        base = commit()
        (root / "README.md").write_text("docs\n")
        documentation = commit()
        git("checkout", "-qb", "diverged-base", base)
        (root / "main.rs").write_text("base-only code\n")
        (root / "formal/model.tla").write_text("base-only model\n")
        newer_base = commit()
        git("checkout", "-q", documentation)
        previous = os.getcwd()
        try:
            os.chdir(directory)
            assert docs_only(newer_base, documentation), "base-only code is outside the PR diff"
            assert not needs_formal(newer_base, documentation), (
                "base-only formal changes are outside the PR diff"
            )
            assert not docs_only(base, base), "an empty diff uses full CI"
            assert needs_formal(base, base), "an empty diff runs formal checks"
            (root / "docs").mkdir()
            (root / "docs/new\nline.md").write_text("newline filename\n")
            newline_doc = commit()
            assert docs_only(base, newline_doc), "NUL-delimited names preserve newline filenames"
            assert not needs_formal(base, newline_doc), "docs-only changes skip formal checks"
            git("checkout", "-q", documentation)
            (root / "main.rs").write_text("changed\n")
            code_only = commit()
            assert not docs_only(base, code_only), "mixed changes use full CI"
            assert not needs_formal(base, code_only), "unrelated code changes skip formal checks"
            git("checkout", "-q", documentation)
            (root / "justfile").write_text("check-formal:\n")
            assert needs_formal(base, commit()), "justfile changes run formal checks"
            git("checkout", "-q", documentation)
            (root / "docs").mkdir()
            git("mv", "formal/model.tla", "docs/moved.md")
            assert needs_formal(base, commit()), "formal-to-docs rename still runs formal checks"
            git("checkout", "-q", documentation)
            (root / "docs").mkdir()
            git("mv", "main.rs", "docs/moved.md")
            assert not docs_only(base, commit()), "source-to-docs rename includes source deletion"
            git("checkout", "-q", documentation)
            git("rm", "README.md")
            assert docs_only(base, commit()), "documentation deletion stays documentation"
            try:
                docs_only("missing-ref", documentation)
            except subprocess.CalledProcessError:
                pass
            else:
                raise AssertionError("an unreadable diff must fail")
            try:
                needs_formal("missing-ref", documentation)
            except subprocess.CalledProcessError:
                pass
            else:
                raise AssertionError("an unreadable formal diff must fail")
        finally:
            os.chdir(previous)
    print("Scope self-test passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", nargs="?")
    parser.add_argument("head", nargs="?")
    parser.add_argument("--formal", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    elif args.base and args.head:
        check = needs_formal if args.formal else docs_only
        print(str(check(args.base, args.head)).lower())
    else:
        parser.error("provide base and head commits, or --self-test")


if __name__ == "__main__":
    main()
