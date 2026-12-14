"""Экспорт результатов расчёта в Markdown и CSV (для отчёта)."""

import csv
import io

from .analysis import cisco_configs, classify_address, relation, suggested_scheme
from .core import Subnet, hosts_formula, int_to_ip, split_bits
from .formatting import ROWS, subnet_values


def to_markdown(subnets: list[Subnet], variant: int | None = None) -> str:
    title = "# Результаты расчёта IP-адресации"
    if variant:
        title += f" (вариант {variant})"
    out = [title, ""]
    for i, s in enumerate(subnets, 1):
        values = subnet_values(s)
        kind, rng = classify_address(s.ip)
        out += [f"## Устройство {i}: {s.cidr}", "",
                "| Параметр | Десятичная запись | Двоичная запись (сеть \\| узел) |",
                "|---|---|---|"]
        for name, key in ROWS:
            binary = split_bits(values[key], s.prefix).replace("|", "\\|")
            out.append(f"| {name} | {int_to_ip(values[key])} | {binary} |")
        extra = f" ({rng.cidr}, {rng.name})" if rng else ""
        out += ["",
                f"- Количество узлов: {hosts_formula(s.prefix)}",
                f"- Тип адреса: {kind}{extra}", ""]
    if len(subnets) == 2:
        a, b = subnets
        s = suggested_scheme(a, b)
        out += ["## Анализ пары сетей", "",
                f"- Сеть 1: {a.network_cidr}, сеть 2: {b.network_cidr}",
                f"- Соотношение: {relation(a, b)}", "",
                "## Предлагаемые настройки", "",
                "| Устройство | IP-адрес | Маска | Шлюз по умолчанию |",
                "|---|---|---|---|",
                f"| ПК1 | {int_to_ip(a.ip)} | {s['mask1']} | {s['gw1']} |",
                f"| ПК2 | {int_to_ip(b.ip)} | {s['mask2']} | {s['gw2']} |",
                f"| R1 G0/0 (LAN1) | {s['gw1']} | {s['mask1']} | — |",
                f"| R1 G0/1 (транзит) | {s['r1_transit']} | {s['transit_mask']} | — |",
                f"| R2 G0/0 (LAN2) | {s['gw2']} | {s['mask2']} | — |",
                f"| R2 G0/1 (транзит) | {s['r2_transit']} | {s['transit_mask']} | — |",
                "", "Конфигурация маршрутизаторов (Cisco IOS):", "",
                "~~~", cisco_configs(a, b), "~~~", ""]
    return "\n".join(out)


def to_csv(subnets: list[Subnet]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["device", "cidr", "parameter", "decimal", "binary"])
    for i, s in enumerate(subnets, 1):
        values = subnet_values(s)
        for name, key in ROWS:
            writer.writerow([i, s.cidr, name, int_to_ip(values[key]),
                             split_bits(values[key], s.prefix)])
        writer.writerow([i, s.cidr, "Количество узлов", s.host_count, ""])
    return buf.getvalue()
