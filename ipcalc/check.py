"""Режим проверки ручного расчёта (--check)."""

import csv
import json
from pathlib import Path

from .core import IPCalcError, Subnet, int_to_ip

# Как пользователь может назвать поле в файле ответов
FIELD_ALIASES = {
    "mask": ("mask", "маска", "маска подсети"),
    "network": ("network", "сеть", "адрес сети"),
    "first_host": ("first_host", "first", "первый узел", "первый адрес узла"),
    "last_host": ("last_host", "last", "последний узел", "последний адрес узла"),
    "broadcast": ("broadcast", "широковещательный", "широковещательный адрес"),
    "hosts": ("hosts", "host_count", "узлов", "количество узлов"),
}
FIELD_NAMES_RU = {
    "mask": "Маска",
    "network": "Адрес сети",
    "first_host": "Первый узел",
    "last_host": "Последний узел",
    "broadcast": "Широковещательный",
    "hosts": "Количество узлов",
}


def expected_answers(s: Subnet) -> dict[str, str]:
    return {
        "mask": int_to_ip(s.mask),
        "network": int_to_ip(s.network),
        "first_host": int_to_ip(s.first_host),
        "last_host": int_to_ip(s.last_host),
        "broadcast": int_to_ip(s.broadcast),
        "hosts": str(s.host_count),
    }


def normalize(value) -> str:
    """Убирает пробелы и переводит двоичную запись в десятичную."""
    text = str(value).strip().lower().replace(" ", "").replace("\u00a0", "")
    if text and set(text) <= {"0", "1", "."} and text.count(".") == 3 and len(text) == 35:
        octets = text.split(".")
        if all(len(o) == 8 for o in octets):
            return ".".join(str(int(o, 2)) for o in octets)
    return text


def _canonical_key(name: str) -> str | None:
    name = name.strip().lower()
    for key, aliases in FIELD_ALIASES.items():
        if name in aliases:
            return key
    return None


def load_answers_file(path: str | Path) -> list[dict]:
    """Читает ответы из JSON или CSV.

    JSON: {"163.166.156.30/15": {"network": "163.166.0.0", ...}, ...}
          или [{"cidr": "...", "network": "..."}, ...]
    CSV:  столбцы cidr,mask,network,first_host,last_host,broadcast,hosts
    """
    path = Path(path)
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            rows = [dict(v, cidr=k) for k, v in data.items()]
        else:
            rows = list(data)
    else:
        with path.open(encoding="utf-8-sig", newline="") as f:
            sample = f.read(2048)
            f.seek(0)
            delim = ";" if sample.count(";") > sample.count(",") else ","
            rows = list(csv.DictReader(f, delimiter=delim))
    result = []
    for row in rows:
        entry = {}
        cidr = None
        for k, v in row.items():
            if k is None or v is None:
                continue
            if k.strip().lower() in ("cidr", "адрес", "ip", "address"):
                cidr = str(v).strip()
                continue
            key = _canonical_key(k)
            if key and str(v).strip():
                entry[key] = str(v).strip()
        if not cidr:
            raise IPCalcError(f"в файле {path} есть строка без адреса (столбец cidr)")
        entry["cidr"] = cidr
        result.append(entry)
    return result


def compare(s: Subnet, answers: dict) -> list[tuple[str, str, str, bool]]:
    """Список (поле, ответ пользователя, правильный ответ, совпало ли)."""
    expected = expected_answers(s)
    rows = []
    for key in FIELD_ALIASES:
        if key not in answers:
            continue
        user = answers[key]
        ok = normalize(user) == normalize(expected[key])
        rows.append((FIELD_NAMES_RU[key], str(user), expected[key], ok))
    return rows
