"""Статистика по диапазону вариантов (--batch)."""

from collections import Counter

from .analysis import (classify_address, relation, special_ranges_inside)
from .core import Subnet, calculate


def collect(variants: dict[int, tuple[str, str]], first: int, last: int) -> list[dict]:
    """Считает оба устройства каждого варианта в диапазоне [first, last]."""
    items = []
    for num in sorted(variants):
        if not first <= num <= last:
            continue
        d1, d2 = variants[num]
        a, b = calculate(d1), calculate(d2)
        items.append({"variant": num, "devices": [a, b], "relation": relation(a, b)})
    return items


def _all_subnets(items: list[dict]) -> list[tuple[int, int, Subnet]]:
    result = []
    for item in items:
        for i, s in enumerate(item["devices"], 1):
            result.append((item["variant"], i, s))
    return result


def analyze(items: list[dict]) -> dict:
    subs = _all_subnets(items)
    prefixes = Counter(s.prefix for _, _, s in subs)
    kinds = Counter()
    kind_details = Counter()
    addr_is_network, addr_is_broadcast = [], []
    covers_special, inside_special = [], []

    for variant, dev, s in subs:
        kind, rng = classify_address(s.ip)
        kinds[kind] += 1
        if rng:
            kind_details[f"{rng.cidr} — {rng.name}"] += 1
        label = f"вариант {variant}, устройство {dev}: {s.cidr}"
        if s.is_network_address:
            addr_is_network.append(label)
        elif s.is_broadcast_address:
            addr_is_broadcast.append(label)
        inside = special_ranges_inside(s)
        if inside:
            covers_special.append((label, [f"{r.cidr} ({r.name})" for r in inside]))
        _, net_rng = classify_address(s.network)
        if net_rng and s.broadcast <= net_rng.broadcast:
            inside_special.append((label, f"{net_rng.cidr} ({net_rng.name})"))

    by_size = sorted(subs, key=lambda t: (t[2].prefix, t[0]))
    biggest = [t for t in by_size if t[2].prefix == by_size[0][2].prefix] if by_size else []
    smallest = [t for t in by_size if t[2].prefix == by_size[-1][2].prefix] if by_size else []
    relations = Counter(item["relation"] for item in items)

    return {
        "variants": len(items),
        "addresses": len(subs),
        "prefixes": dict(sorted(prefixes.items())),
        "kinds": dict(kinds),
        "kind_details": dict(kind_details),
        "biggest": biggest,
        "smallest": smallest,
        "addr_is_network": addr_is_network,
        "addr_is_broadcast": addr_is_broadcast,
        "covers_special": covers_special,
        "inside_special": inside_special,
        "relations": dict(relations),
    }


def _num(n: int) -> str:
    return f"{n:,}".replace(",", " ")


def _describe(t: tuple[int, int, Subnet]) -> str:
    variant, dev, s = t
    return (f"вариант {variant}, устройство {dev}: {s.cidr} — сеть {s.network_cidr}, "
            f"адресов 2^{32 - s.prefix} = {_num(s.total_addresses)}")


def markdown_report(items: list[dict], first: int, last: int, group: str = "") -> str:
    st = analyze(items)
    total = st["addresses"]
    title = f"# Статистика по вариантам {first}–{last}"
    if group:
        title += f" (группа {group})"
    out = [title, "",
           f"Вариантов: **{st['variants']}**, адресов устройств: **{total}**.", ""]

    out += ["## Распределение длин префикса", "",
            "| Префикс | Бит узла | Адресов в сети | Кол-во | Доля |",
            "|---|---|---|---|---|"]
    for p, c in st["prefixes"].items():
        out.append(f"| /{p} | {32 - p} | {_num(1 << (32 - p))} | {c} | {c / total:.1%} |")
    out.append("")

    out += ["## Тип адресов устройств", "", "| Тип | Кол-во | Доля |", "|---|---|---|"]
    for kind in ("публичный", "частный", "специальный"):
        c = st["kinds"].get(kind, 0)
        out.append(f"| {kind} | {c} | {c / total:.1%} |")
    if st["kind_details"]:
        out += ["", "Какие именно специальные диапазоны встретились:", ""]
        for name, c in st["kind_details"].items():
            out.append(f"- {name}: {c}")
    out.append("")

    out += ["## Самые большие и самые маленькие сети", "", "**Самые большие:**", ""]
    out += [f"- {_describe(t)}" for t in st["biggest"]]
    out += ["", "**Самые маленькие:**", ""]
    out += [f"- {_describe(t)}" for t in st["smallest"]]
    out.append("")

    out += ["## Адрес устройства совпадает с адресом сети или широковещательным", ""]
    out.append(f"Совпадает с адресом сети: **{len(st['addr_is_network'])}**")
    out += [f"- {x}" for x in st["addr_is_network"]]
    out.append("")
    out.append(f"Совпадает с широковещательным адресом: **{len(st['addr_is_broadcast'])}**")
    out += [f"- {x}" for x in st["addr_is_broadcast"]]
    out.append("")

    out += ["## Сети и специальные диапазоны", ""]
    out.append("Сеть устройства **целиком содержит** специальный диапазон (бывает при коротком "
               "префиксе, например /7): " f"**{len(st['covers_special'])}**")
    out += [f"- {label}: {', '.join(r)}" for label, r in st["covers_special"]]
    out.append("")
    out.append("Сеть устройства **сама целиком лежит** внутри специального диапазона "
               "(частный или служебный адрес): " f"**{len(st['inside_special'])}**")
    out += [f"- {label}: {r}" for label, r in st["inside_special"]]
    out.append("")

    out += ["## Соотношение сетей внутри варианта", "",
            "| Соотношение | Вариантов |", "|---|---|"]
    for rel, c in st["relations"].items():
        out.append(f"| {rel} | {c} |")
    out.append("")

    out += ["## Все варианты диапазона", "",
            "| Вариант | Устройство 1 | Сеть 1 | Узлов 1 | Устройство 2 | Сеть 2 "
            "| Узлов 2 | Соотношение |",
            "|---|---|---|---|---|---|---|---|"]
    for item in items:
        a, b = item["devices"]
        out.append(f"| {item['variant']} | {a.cidr} | {a.network_cidr} | {_num(a.host_count)} "
                   f"| {b.cidr} | {b.network_cidr} | {_num(b.host_count)} | {item['relation']} |")
    out.append("")
    return "\n".join(out)


def save_chart(items: list[dict], path: str, first: int, last: int) -> bool:
    """Столбчатая диаграмма распределения префиксов. False, если нет matplotlib."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False
    st = analyze(items)
    xs = list(range(0, 33))
    ys = [st["prefixes"].get(p, 0) for p in xs]
    fig, ax = plt.subplots(figsize=(11, 5), dpi=150)
    colors = ["#1f77b4" if y else "#dddddd" for y in ys]
    ax.bar(xs, ys, color=colors)
    for x, y in zip(xs, ys):
        if y:
            ax.text(x, y + 0.05, str(y), ha="center", va="bottom", fontsize=9)
    ax.set_xticks(xs)
    ax.set_xticklabels([f"/{p}" for p in xs], rotation=90, fontsize=8)
    ax.set_xlabel("Длина префикса")
    ax.set_ylabel("Количество адресов устройств")
    ax.set_title(f"Распределение длин префикса, варианты {first}–{last}")
    ax.set_ylim(0, max(ys) + 1)
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
    return True
