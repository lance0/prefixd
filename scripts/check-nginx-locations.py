#!/usr/bin/env python3
"""Check that two nginx configurations have the same locations.

The HTTPS example repeats the HTTP configuration's locations and may add only
HTTPS-only directives inside them, such as Strict-Transport-Security.
"""

import re
import sys
from pathlib import Path

HTTPS_ONLY_PREFIXES = ("add_header Strict-Transport-Security ",)


def locations(path: Path) -> list[tuple[str, tuple[str, ...]]]:
    text = re.sub(r"#.*$", "", path.read_text(), flags=re.MULTILINE)
    found = []
    for match in re.finditer(r"(?m)^\s*location\s+([^{]+?)\s*\{([^{}]*)\}", text):
        header = " ".join(match.group(1).split())
        body = []
        for raw in match.group(2).splitlines():
            line = " ".join(raw.split())
            if not line or line.startswith(HTTPS_ONLY_PREFIXES):
                continue
            body.append(line)
        found.append((header, tuple(body)))
    if not found:
        raise ValueError(f"{path}: no location blocks found")
    return sorted(found)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(f"usage: {argv[0]} BASE NGINX_HTTPS", file=sys.stderr)
        return 2
    base_path, https_path = Path(argv[1]), Path(argv[2])
    base = locations(base_path)
    https = locations(https_path)
    if base == https:
        print("OK: nginx locations match apart from HTTPS-only directives")
        return 0
    base_map, https_map = dict(base), dict(https)
    for header in sorted(base_map.keys() | https_map.keys()):
        if base_map.get(header) != https_map.get(header):
            print(f"location differs: {header}", file=sys.stderr)
            print(f"  {base_path}: {base_map.get(header)}", file=sys.stderr)
            print(f"  {https_path}: {https_map.get(header)}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
