#!/usr/bin/env python3
"""Merge the per-change fragments under `changelog.d/` into `CHANGELOG.md`.

changelog.d/README.md documents the format and the rules. The fragments go into
`[Unreleased]` by category, then file name, after the entries it already holds,
and are deleted. scripts/release-prepare.sh runs this before it rolls the section.

Usage:
  scripts/assemble-changelog.py                      merge and delete the fragments
  scripts/assemble-changelog.py --check              validate only
  scripts/assemble-changelog.py --check --base REF   also compare with REF: a changed
      section of a version that REF already has fails, unless a commit in REF..HEAD has
      the trailer `Changelog-edit: X.Y.Z`, and so do fragments left over when the
      Cargo.toml version changed
"""

from __future__ import annotations

import argparse
import re
import runpy
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
FRAGMENT_DIR = "changelog.d"
README = "README.md"
CHANGELOG = "CHANGELOG.md"
UNRELEASED = "Unreleased"
# The subsection order of a release section in CHANGELOG.md.
CATEGORIES = (
    "Upgrade notes",
    "Known limitations",
    "Security",
    "Added",
    "Changed",
    "Fixed",
)
SECTION = re.compile(r"(?m)^## \[[^\]\n]+\][^\n]*$")
SUBSECTION = re.compile(r"(?m)^### [^\n]*$")
CONFLICT_MARKER = re.compile(r"(?m)^(?:<{7}|={7}|>{7}|\|{7})(?:\s|$)")
# A link target relative to `changelog.d/`, which becomes root-relative, or an
# inline code span (a whole backtick run closed by an equal run), whose literal
# text is kept. The opening run must not be backslash-escaped, so any even run
# of backslashes before it is consumed; inside a span a backslash is literal.
# Not a Markdown parser: fragments hold prose, links, and code.
FRAGMENT_RELATIVE_LINK = re.compile(
    r"(?s)(?<!\\)(?:\\\\)*(?<!`)(?P<tick>`+)(?!`).*?(?<!`)(?P=tick)(?!`)|\]\(\.\./"
)


class Fragment(NamedTuple):
    name: str
    category: str
    body: str  # the bullets, without surrounding blank lines, newline-terminated


def parse_fragment(name: str, text: str) -> Fragment:
    if CONFLICT_MARKER.search(text):
        raise ValueError(f"{name}: unresolved merge-conflict marker")
    lines = text.split("\n")
    heading = lines[0].rstrip("\r")
    category = heading[4:] if heading.startswith("### ") else None
    if category not in CATEGORIES:
        raise ValueError(
            f"{name}: first line must be one of "
            + ", ".join(f"`### {c}`" for c in CATEGORIES)
            + f", got {heading!r}"
        )
    body = "\n".join(lines[1:]).strip("\n")
    if not body.strip():
        raise ValueError(f"{name}: no bullet under `{heading}`")
    if not body.startswith("- "):
        raise ValueError(f"{name}: body must start with a `- ` bullet")
    for number, line in enumerate(body.split("\n"), start=2):
        if line.strip() and not (line.startswith("- ") or line.startswith("  ")):
            raise ValueError(
                f"{name}:{number}: expected a `- ` bullet or an indented "
                f"continuation line, got {line!r}"
            )
        if re.match(r"\s*(?:- )?\[[^\]]+\]:\s", line):
            raise ValueError(f"{name}:{number}: write the link inline, `[text](../docs/...)`")
    return Fragment(name, category, root_relative_links(body) + "\n")


def root_relative_links(body: str) -> str:
    """Drop the leading `../` of link targets outside inline code spans."""
    return FRAGMENT_RELATIVE_LINK.sub(lambda m: m.group() if m.group("tick") else "](", body)


def load_fragments(root: Path) -> list[Fragment]:
    """Return every fragment under `changelog.d/`, sorted by file name."""
    directory = root / FRAGMENT_DIR
    if not directory.is_dir():
        return []
    fragments = []
    for path in sorted(directory.iterdir()):
        if path.name == README:
            continue
        if path.suffix != ".md" or not path.is_file():
            raise ValueError(f"{FRAGMENT_DIR}/{path.name}: not a `.md` fragment")
        fragments.append(parse_fragment(f"{FRAGMENT_DIR}/{path.name}", path.read_text("utf-8")))
    return fragments


def bullets(body: str, *, strict: bool = False) -> list[str]:
    """Split a subsection body into whitespace-normalized bullets."""
    found: list[list[str]] = []
    for line in body.split("\n"):
        if line.startswith("- "):
            found.append([line])
        elif found and line.startswith("  "):
            found[-1].append(line)
        elif strict and line.strip():
            raise ValueError(f"start a bullet with '- ' or indent its continuation: {line[:90]}")
    return [" ".join(" ".join(item).split()) for item in found]


def split_unreleased(changelog: str) -> tuple[str, str, str]:
    """Return (text through the heading line, section body, rest of the file)."""
    heading = re.search(rf"(?m)^## \[{UNRELEASED}\][^\n]*\n", changelog)
    if heading is None:
        raise ValueError(f"{CHANGELOG}: no `## [{UNRELEASED}]` section")
    rest = changelog[heading.end() :]
    following = SECTION.search(rest)
    end = len(rest) if following is None else following.start()
    return changelog[: heading.end()], rest[:end], rest[end:]


def subsections(body: str) -> tuple[str, list[tuple[str, str]]]:
    """Split a section body into its preamble and `(category, bullets)` pairs."""
    matches = list(SUBSECTION.finditer(body))
    preamble = body[: matches[0].start()] if matches else body
    parts = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        parts.append((match.group()[4:].rstrip(), body[match.end() : end].strip("\n")))
    return preamble.strip("\n"), parts


def assemble(changelog: str, fragments: list[Fragment]) -> str:
    """Return the changelog with the fragments merged into `[Unreleased]`."""
    head, body, tail = split_unreleased(changelog)
    if not fragments:
        return changelog
    preamble, parts = subsections(body)
    seen: dict[str, str] = {}
    for category, text in [("(top)", preamble), *parts]:
        for bullet in bullets(text):
            seen.setdefault(bullet, f"[{UNRELEASED}] `### {category}`")
    for fragment in fragments:
        for bullet in bullets(fragment.body):
            if bullet in seen:
                raise ValueError(
                    f"{fragment.name}: bullet already present in {seen[bullet]}: {bullet[:60]!r}"
                )
            seen[bullet] = fragment.name
    for category in CATEGORIES:
        addition = "".join(f.body for f in fragments if f.category == category)
        if not addition:
            continue
        for index, (existing, text) in enumerate(parts):
            if existing == category:
                parts[index] = (category, f"{text}\n{addition}".strip("\n"))
                break
        else:
            rank = CATEGORIES.index(category)
            position = next(
                (
                    i
                    for i, (existing, _) in enumerate(parts)
                    if existing in CATEGORIES and CATEGORIES.index(existing) > rank
                ),
                len(parts),
            )
            parts.insert(position, (category, addition.strip("\n")))
    rendered = "\n" + (f"{preamble}\n\n" if preamble else "")
    rendered += "".join(f"### {category}\n\n{text}\n\n" for category, text in parts)
    return head + rendered + tail


def released_sections(changelog: str) -> dict[str, str]:
    """Each version's section, without the compare links that end the file."""
    text = re.sub(rf"(?m)^\[(?:{UNRELEASED}|\d[^\]\n]*)\]: \S+$", "", changelog)
    starts = [match.start() for match in SECTION.finditer(text)]
    sections = [text[a:b].rstrip() for a, b in zip(starts, [*starts[1:], len(text)], strict=True)]
    found = {}
    for section in sections:
        name = section[4 : section.index("]")]
        if name in found:
            raise ValueError(f"{CHANGELOG}: more than one `## [{name}]` section")
        found[name] = section
    found.pop(UNRELEASED, None)
    return found


def check_against(root: Path, base: str, changelog: str, fragments: list, edits: bool):
    """Compare the checkout with the commit it goes on top of."""

    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(root), *args], text=True)

    def version(cargo: str) -> str:
        return tomllib.loads(cargo)["package"]["version"]

    release = version((root / "Cargo.toml").read_text("utf-8"))
    if fragments and release != version(git("show", f"{base}:Cargo.toml")):
        raise ValueError(
            f"{fragments[0].name}: left over in the release of {release}; "
            f"move its entry into the `## [{release}]` section of {CHANGELOG}"
        )
    if edits:
        return
    trailers = git("log", "--format=%(trailers:key=Changelog-edit,valueonly)", f"{base}..HEAD")
    now = released_sections(changelog)
    for released, section in released_sections(git("show", f"{base}:{CHANGELOG}")).items():
        if now.get(released) != section and released not in trailers.split():
            raise ValueError(
                f"{CHANGELOG}: the released section [{released}] changed. Move a new entry to "
                f"{FRAGMENT_DIR}/; for a deliberate edit, see {FRAGMENT_DIR}/{README}"
            )


def run(root: Path, check: bool, base: str | None = None, edits: bool = False) -> str:
    fragments = load_fragments(root)
    changelog_path = root / CHANGELOG
    changelog = changelog_path.read_text("utf-8")
    if CONFLICT_MARKER.search(changelog):
        raise ValueError(f"{CHANGELOG}: unresolved merge-conflict marker")
    assembled = assemble(changelog, fragments)
    if base:
        check_against(root, base, changelog, fragments, edits)
    # Fail while the notes are still growing or edited, not after the release merge.
    release_notes = runpy.run_path(str(Path(__file__).with_name("release-notes.py")))
    # Links in the notes contain the version, so stand in one that is long enough.
    pending = "99.99.99"
    dated = assembled.replace(f"## [{UNRELEASED}]", f"## [{pending}] - 2000-01-01", 1)
    for version in (pending, *list(released_sections(changelog))[:1]):
        try:
            release_notes["notes"](dated, version)
        except release_notes["NoSection"]:
            pass  # an empty [Unreleased] or an undated old heading
        except release_notes["NotesError"] as error:
            raise ValueError(str(error).replace(pending, f"[{UNRELEASED}]")) from error
    if not fragments:
        return "no changelog fragments to assemble"
    counts = ", ".join(
        f"{c}: {n}" for c in CATEGORIES if (n := sum(f.category == c for f in fragments))
    )
    if check:
        return f"{len(fragments)} changelog fragments assemble cleanly ({counts})"
    changelog_path.write_text(assembled, "utf-8")
    for fragment in fragments:
        (root / fragment.name).unlink()
    return f"assembled {len(fragments)} changelog fragments into [{UNRELEASED}] ({counts})"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="validate without writing")
    parser.add_argument("--base", metavar="REF", help="with --check: also compare with REF")
    parser.add_argument(
        "--allow-released-edits",
        action="store_true",
        help="with --base: accept changed sections of released versions",
    )
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.base and not args.check:
        parser.error("--base needs --check")
    try:
        result = run(args.root, args.check, args.base, args.allow_released_edits)
        print(f"changelog fragments: {result}")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"changelog fragments: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
