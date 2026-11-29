"""Check local Markdown links and pinned dependency entries."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import urlparse


ROOT = Path(__file__).resolve().parents[1]
LINK_PATTERN = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def check_docs(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    markdown = [root / "README.md", root / "USERGUIDE.md", *sorted((root / "docs").rglob("*.md"))]
    for document in markdown:
        if not document.is_file():
            errors.append(f"Отсутствует документ: {document.relative_to(root)}")
            continue
        content = document.read_text(encoding="utf-8")
        for match in LINK_PATTERN.finditer(content):
            target = match.group(1).strip().split()[0].strip("<>")
            parsed = urlparse(target)
            if parsed.scheme or target.startswith("//") or not parsed.path:
                continue
            relative_target = parsed.path.split("#", 1)[0]
            if not relative_target:
                continue
            resolved = (document.parent / relative_target).resolve()
            if not resolved.exists():
                errors.append(f"Битая ссылка в {document.relative_to(root)}: {relative_target}")

    lock_path = root / "requirements-lock.txt"
    if lock_path.is_file():
        for line_number, line in enumerate(lock_path.read_text(encoding="utf-8").splitlines(), 1):
            candidate = line.strip()
            if not candidate or candidate.startswith("#"):
                continue
            if "==" not in candidate:
                errors.append(f"Не закреплена версия {lock_path.name}:{line_number}: {candidate}")
    else:
        errors.append("Отсутствует requirements-lock.txt")

    for required in (
        "README.md",
        "USERGUIDE.md",
        "docs/ARCHITECTURE.md",
        "docs/PROTOCOL.md",
        "docs/THREAT_MODEL.md",
    ):
        if not (root / required).is_file():
            errors.append(f"Отсутствует обязательный файл: {required}")
    return errors


def main() -> None:
    errors = check_docs()
    if errors:
        print("\n".join(errors), file=sys.stderr)
        raise SystemExit(1)
    print("Документы, локальные ссылки и lock-файл проверены.")


if __name__ == "__main__":
    main()
