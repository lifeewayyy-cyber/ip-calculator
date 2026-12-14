"""Чтение списка вариантов ДЗ №3 из CSV, текста или PDF (через pdftotext)."""

import csv
import re
import shutil
import subprocess
from pathlib import Path

from .core import IPCalcError

ROW_RE = re.compile(
    r"^\s*(\d{1,3})\s+(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s+(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s*$"
)


def parse_variants_text(text: str) -> dict[int, tuple[str, str]]:
    variants: dict[int, tuple[str, str]] = {}
    for line in text.replace("\f", "\n").splitlines():
        m = ROW_RE.match(line)
        if not m:
            continue
        num = int(m.group(1))
        if num in variants and variants[num] != (m.group(2), m.group(3)):
            raise IPCalcError(f"вариант {num} встречается дважды с разными адресами")
        variants[num] = (m.group(2), m.group(3))
    if not variants:
        raise IPCalcError("в тексте не найдено ни одного варианта")
    return variants


def pdf_to_text(path: Path) -> str:
    if shutil.which("pdftotext") is None:
        raise IPCalcError("для чтения PDF нужен pdftotext (poppler-utils); "
                          "используйте извлечённый текст или data/variants.csv")
    result = subprocess.run(["pdftotext", "-layout", str(path), "-"],
                            capture_output=True, text=True, encoding="utf-8")
    if result.returncode != 0:
        raise IPCalcError(f"pdftotext не смог прочитать {path}")
    return result.stdout


def load_variants(path: str | Path) -> dict[int, tuple[str, str]]:
    path = Path(path)
    if not path.exists():
        raise IPCalcError(f"файл {path} не найден")
    suffix = path.suffix.lower()
    if suffix == ".csv":
        variants = {}
        with path.open(encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                variants[int(row["variant"])] = (row["device1"].strip(), row["device2"].strip())
        return variants
    if suffix == ".pdf":
        return parse_variants_text(pdf_to_text(path))
    return parse_variants_text(path.read_text(encoding="utf-8", errors="replace"))


def save_variants_csv(variants: dict[int, tuple[str, str]], path: str | Path) -> None:
    with Path(path).open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["variant", "device1", "device2"])
        for num in sorted(variants):
            writer.writerow([num, *variants[num]])


def default_variants_path() -> Path:

    return Path(__file__).resolve().parent.parent / "data" / "variants.csv"
