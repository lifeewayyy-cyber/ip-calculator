"""Оформление вывода: цвета ANSI, таблицы, пошаговый разбор."""

import os
import re
import sys

from .analysis import (classify_address, relation, scheme_ascii, cisco_configs,
                       special_ranges_inside, suggested_scheme)
from .core import Subnet, hosts_formula, int_to_bin, int_to_ip, split_bits

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

COLORS = {
    "net": "\x1b[1;36m",     # биты сети — голубой
    "host": "\x1b[1;33m",    # биты узла — жёлтый
    "sep": "\x1b[1;31m",     # разделитель |
    "title": "\x1b[1;37m",
    "ok": "\x1b[1;32m",
    "bad": "\x1b[1;31m",
    "dim": "\x1b[2m",
    "reset": "\x1b[0m",
}


def enable_windows_ansi() -> None:
    """Включает обработку ANSI-последовательностей в консоли Windows 10+."""
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:  # старая консоль, работаем без цветов
        pass


def color_enabled(mode: str = "auto", stream=None) -> bool:
    """mode: 'auto' (цвет, если вывод в терминал), 'always', 'never'."""
    if mode == "always":
        return True
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    stream = stream or sys.stdout
    return hasattr(stream, "isatty") and stream.isatty()


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


class Palette:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: str, color: str) -> str:
        if not self.enabled or not text:
            return text
        return f"{COLORS[color]}{text}{COLORS['reset']}"


def paint_bits(value: int, prefix: int, pal: Palette) -> str:
    """Двоичная запись: биты сети и узла разными цветами, между ними '|'."""
    text = split_bits(value, prefix)
    if not pal.enabled:
        return text
    idx = text.find("|")
    if idx < 0:
        return text
    left, right = text[:idx], text[idx + 1:]
    return pal(left, "net") + pal("|", "sep") + pal(right, "host")


def visible_len(text: str) -> int:
    return len(strip_ansi(text))


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - visible_len(text))


ROWS = [
    ("IP-адрес устройства", "ip"),
    ("Маска подсети", "mask"),
    ("Адрес сети", "network"),
    ("Первый адрес узла", "first_host"),
    ("Последний адрес узла", "last_host"),
    ("Широковещательный адрес", "broadcast"),
]


def subnet_values(s: Subnet) -> dict:
    return {
        "ip": s.ip, "mask": s.mask, "network": s.network,
        "first_host": s.first_host, "last_host": s.last_host,
        "broadcast": s.broadcast,
    }


def format_subnet(s: Subnet, title: str, pal: Palette) -> str:
    values = subnet_values(s)
    header = ("Параметр", "Десятичная запись", "Двоичная запись (сеть ¦ узел)")
    table = [(name, int_to_ip(values[key]), paint_bits(values[key], s.prefix, pal))
             for name, key in ROWS]
    widths = [max(len(header[i]), *(visible_len(r[i]) for r in table)) for i in range(3)]

    line = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    out = [pal(f"=== {title}: {s.cidr} ===", "title"), line]
    out.append("| " + " | ".join(pad(h, w) for h, w in zip(header, widths)) + " |")
    out.append(line)
    for row in table:
        out.append("| " + " | ".join(pad(c, w) for c, w in zip(row, widths)) + " |")
    out.append(line)

    kind, rng = classify_address(s.ip)
    extra = f" — {rng.cidr}, {rng.name}, {rng.rfc}" if rng else ""
    out.append(f"Длина префикса: /{s.prefix}, бит узла: {s.host_bits}")
    out.append(f"Количество узлов: {hosts_formula(s.prefix)}")
    out.append(f"Тип адреса устройства: {kind}{extra}")
    if not s.has_broadcast:
        out.append("Примечание: для /31 и /32 широковещательный адрес не используется "
                   "(RFC 3021), оба/единственный адрес можно назначать узлам.")
    if s.is_network_address:
        out.append("Примечание: адрес устройства совпадает с адресом сети.")
    elif s.is_broadcast_address:
        out.append("Примечание: адрес устройства совпадает с широковещательным адресом сети.")
    inside = special_ranges_inside(s)
    if inside and s.prefix < 32:
        names = ", ".join(f"{r.cidr} ({r.name})" for r in inside)
        out.append(f"Примечание: сеть целиком содержит специальные диапазоны: {names}")
    return "\n".join(out)


def format_steps(s: Subnet, pal: Palette) -> str:
    ip_octets = int_to_ip(s.ip).split(".")
    out = [pal(f"--- Пошаговый расчёт для {s.cidr} ---", "title")]
    out.append("Шаг 1. Переводим октеты IP-адреса в двоичный вид:")
    for o in ip_octets:
        out.append(f"    {int(o):>3} = {int(o):08b}")
    out.append(f"    IP-адрес: {paint_bits(s.ip, s.prefix, pal)}")

    out.append(f"Шаг 2. Строим маску /{s.prefix}: {s.prefix} единиц, затем {s.host_bits} нулей")
    out.append(f"    Маска:    {paint_bits(s.mask, s.prefix, pal)} = {int_to_ip(s.mask)}")

    out.append("Шаг 3. Адрес сети = IP-адрес AND маска (хостовые биты обнуляются):")
    out.append(f"    IP     {split_bits(s.ip, s.prefix)}")
    out.append(f"    Маска  {split_bits(s.mask, s.prefix)}")
    out.append(f"    AND    {paint_bits(s.network, s.prefix, pal)} = {int_to_ip(s.network)}")

    out.append("Шаг 4. Инвертированная маска (wildcard), хостовые биты = 1:")
    out.append(f"    NOT    {split_bits(s.wildcard, s.prefix)} = {int_to_ip(s.wildcard)}")

    out.append("Шаг 5. Широковещательный адрес = адрес сети OR инвертированная маска:")
    out.append(f"    Сеть   {split_bits(s.network, s.prefix)}")
    out.append(f"    NOT    {split_bits(s.wildcard, s.prefix)}")
    out.append(f"    OR     {paint_bits(s.broadcast, s.prefix, pal)} = {int_to_ip(s.broadcast)}")

    if s.prefix <= 30:
        out.append("Шаг 6. Первый адрес узла = адрес сети + 1:")
        out.append(f"    {int_to_ip(s.network)} + 1 = {int_to_ip(s.first_host)}")
        out.append("Шаг 7. Последний адрес узла = широковещательный адрес - 1:")
        out.append(f"    {int_to_ip(s.broadcast)} - 1 = {int_to_ip(s.last_host)}")
    else:
        out.append("Шаг 6-7. Для /31 и /32 адреса сети и широковещательный не резервируются,")
        out.append("    поэтому диапазон узлов совпадает с диапазоном адресов сети (RFC 3021).")
    out.append(f"Шаг 8. Количество узлов = {hosts_formula(s.prefix)}")
    return "\n".join(out)


def format_pair_analysis(a: Subnet, b: Subnet, pal: Palette) -> str:
    rel = relation(a, b)
    out = [pal("=== Анализ пары сетей ===", "title")]
    out.append(f"Сеть устройства 1: {a.network_cidr}  "
               f"({int_to_ip(a.network)} - {int_to_ip(a.broadcast)})")
    out.append(f"Сеть устройства 2: {b.network_cidr}  "
               f"({int_to_ip(b.network)} - {int_to_ip(b.broadcast)})")
    out.append(f"Соотношение сетей: {rel}")
    for i, s in enumerate((a, b), 1):
        kind, rng = classify_address(s.ip)
        net_kind, net_rng = classify_address(s.network)
        text = f"Устройство {i} ({int_to_ip(s.ip)}): {kind}"
        if rng:
            text += f" [{rng.cidr}, {rng.name}]"
        if net_rng and net_rng is not rng:
            text += f"; сеть начинается в диапазоне {net_rng.cidr} ({net_rng.name})"
        out.append(text)

    if rel == "не пересекаются":
        out.append("Вывод: сети разные и не имеют общих адресов, напрямую (в одном "
                   "канальном сегменте) устройства связаться не могут — нужен маршрутизатор.")
    elif rel == "совпадают":
        out.append("Вывод: устройства находятся в одной сети — маршрутизатор не нужен, "
                   "достаточно коммутатора.")
    else:
        out.append("Вывод: одна сеть является частью другой, но маски у устройств разные. "
                   "Нужен маршрутизатор либо согласование маски на обоих устройствах.")

    s = suggested_scheme(a, b)
    out.append("")
    out.append(pal("--- Предлагаемая схема объединения ---", "title"))
    out.append(scheme_ascii(a, b).strip("\n"))
    out.append("")
    out.append("Настройки устройств:")
    out.append(f"  ПК1: IP {int_to_ip(a.ip)}, маска {s['mask1']}, шлюз {s['gw1']}")
    out.append(f"  ПК2: IP {int_to_ip(b.ip)}, маска {s['mask2']}, шлюз {s['gw2']}")
    out.append(f"  R1:  G0/0 {s['gw1']} {s['mask1']} (шлюз сети {s['net1']}); "
               f"G0/1 {s['r1_transit']} {s['transit_mask']}")
    out.append(f"  R2:  G0/0 {s['gw2']} {s['mask2']} (шлюз сети {s['net2']}); "
               f"G0/1 {s['r2_transit']} {s['transit_mask']}")
    out.append(f"  Статические маршруты: на R1 — {s['net2']} через {s['r2_transit']}; "
               f"на R2 — {s['net1']} через {s['r1_transit']}")
    out.append("")
    out.append(pal("--- Конфигурация Cisco IOS ---", "title"))
    out.append(cisco_configs(a, b))
    return "\n".join(out)
