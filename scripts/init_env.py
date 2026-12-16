"""Create a local .env from .env.example, generating strong random secrets.

- Every value equal to CHANGE_ME is replaced with a random URL-safe secret.
- Empty values (third-party API keys) are left empty and listed for manual entry.
- Refuses to run if .env would not be git-ignored, and never overwrites an
  existing .env unless --force is given.

Usage:
    python scripts/init_env.py [--force]
"""
from __future__ import annotations

import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / ".env.example"
TARGET = ROOT / ".env"
PLACEHOLDER = "CHANGE_ME"


def is_git_ignored(path: Path) -> bool:
    result = subprocess.run(
        ["git", "check-ignore", "-q", str(path.relative_to(ROOT))],
        cwd=ROOT, capture_output=True, check=False,
    )
    return result.returncode == 0


def strong_secret() -> str:
    """URL-safe random secret that also meets the Wazuh API password policy
    (8-64 chars, upper, lower, digit and symbol): token_urlsafe alone may lack a symbol."""
    while True:
        value = secrets.token_urlsafe(32)
        if (any(c.isupper() for c in value) and any(c.islower() for c in value)
                and any(c.isdigit() for c in value) and any(c in "-_" for c in value)):
            return value


def main() -> int:
    if not is_git_ignored(TARGET):
        print("refusing: .env is not git-ignored; fix .gitignore first")
        return 1
    if TARGET.exists() and "--add-missing" in sys.argv:
        # Append keys added to .env.example since .env was created; existing values untouched.
        present = {line.split("=", 1)[0].strip() for line in TARGET.read_text(encoding="utf-8").splitlines()
                   if "=" in line and not line.lstrip().startswith("#")}
        added = []
        for line in TEMPLATE.read_text(encoding="utf-8").splitlines():
            if "=" not in line or line.lstrip().startswith("#"):
                continue
            key, value = line.split("=", 1)
            if key.strip() not in present:
                added.append(f"{key.strip()}={strong_secret() if value.strip() == PLACEHOLDER else value}")
        if added:
            with TARGET.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write("\n".join(added) + "\n")
        print(f"added {len(added)} missing key(s): {', '.join(a.split('=', 1)[0] for a in added) or 'none'}")
        return 0
    if TARGET.exists() and "--force" not in sys.argv:
        print(".env already exists; use --force to regenerate (this rotates every generated secret),"
              " or --add-missing to append only new keys")
        return 1

    lines_out: list[str] = []
    manual: list[str] = []
    generated = 0
    for line in TEMPLATE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            lines_out.append(line)
            continue
        key, value = line.split("=", 1)
        if value.strip() == PLACEHOLDER:
            value = strong_secret()
            generated += 1
        elif value.strip() == "":
            manual.append(key.strip())
        lines_out.append(f"{key}={value}")

    TARGET.write_text("\n".join(lines_out) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote .env with {generated} generated secrets")
    if manual:
        print("fill in by hand:", ", ".join(manual))
    return 0


if __name__ == "__main__":
    sys.exit(main())
