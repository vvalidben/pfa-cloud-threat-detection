"""Keep Mermaid diagrams embedded in docs identical to docs/diagrams/*.mmd.

The .mmd files are the single source of truth. Docs embed them between markers:

    <!-- diagram: 03-network-topology -->
    ```mermaid
    ...
    ```
    <!-- /diagram -->

Usage:
    python scripts/sync_diagrams.py          # rewrite embedded blocks from .mmd
    python scripts/sync_diagrams.py --check  # exit 1 if any block is out of date (CI)
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIAGRAMS = ROOT / "docs" / "diagrams"
DOCS = sorted((ROOT / "docs").glob("*.md"))
BLOCK = re.compile(
    r"(<!-- diagram: (?P<name>[\w.-]+) -->\n)```mermaid\n.*?```\n(<!-- /diagram -->)",
    re.DOTALL,
)


def render(match: re.Match[str], missing: list[str]) -> str:
    name = match.group("name")
    src = DIAGRAMS / f"{name}.mmd"
    if not src.exists():
        missing.append(name)
        return match.group(0)
    body = src.read_text(encoding="utf-8").rstrip("\n")
    return f"{match.group(1)}```mermaid\n{body}\n```\n{match.group(3)}"


def main() -> int:
    check = "--check" in sys.argv
    stale: list[str] = []
    missing: list[str] = []
    for doc in DOCS:
        text = doc.read_text(encoding="utf-8")
        new = BLOCK.sub(lambda m: render(m, missing), text)
        if new != text:
            stale.append(doc.relative_to(ROOT).as_posix())
            if not check:
                doc.write_text(new, encoding="utf-8", newline="\n")
    if missing:
        print("missing diagram sources:", ", ".join(sorted(set(missing))))
        return 1
    if check and stale:
        print("out-of-date diagrams in:", ", ".join(stale))
        print("run: python scripts/sync_diagrams.py")
        return 1
    print("updated:" if stale else "all diagrams in sync", ", ".join(stale))
    return 0


if __name__ == "__main__":
    sys.exit(main())
