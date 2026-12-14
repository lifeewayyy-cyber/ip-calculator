"""Интерфейс командной строки."""

import argparse
import sys
from pathlib import Path

from . import __version__
from .check import FIELD_NAMES_RU, compare, load_answers_file
from .core import IPCalcError, Subnet, calculate
from .export import to_csv, to_markdown
from .formatting import (Palette, color_enabled, enable_windows_ansi,
                         format_pair_analysis, format_steps, format_subnet)
from .stats import collect, markdown_report, save_chart
from .variants import default_variants_path, load_variants, save_variants_csv

EPILOG = """примеры:
  python -m ipcalc 163.166.156.30/15 61.14.166.19/20
  python -m ipcalc 163.166.156.30/15 --steps
  python -m ipcalc --variant 245 --steps
  python -m ipcalc --variant 245 --export md -o variant_245.md
  python -m ipcalc 163.166.156.30/15 --check answers.json
  python -m ipcalc --batch --range 241-270 --group ББИ-26-6-3 -o stats.md
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m ipcalc",
        description="Учебный калькулятор IPv4-адресации (ДЗ №3 «IP-адресация»). "
                    "Все вычисления выполняются побитовыми операциями.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("addresses", nargs="*", metavar="АДРЕС/ПРЕФИКС",
                   help="один или два адреса, например 163.166.156.30/15")
    p.add_argument("--variant", "-v", type=int, metavar="N",
                   help="взять адреса варианта N из списка вариантов")
    p.add_argument("--data", metavar="ФАЙЛ", default=None,
                   help="список вариантов (csv, txt или pdf); по умолчанию data/variants.csv")
    p.add_argument("--steps", "-s", action="store_true",
                   help="показать пошаговый расчёт (AND с маской, инверсия и т. д.)")
    p.add_argument("--check", nargs="?", const="", metavar="ФАЙЛ",
                   help="проверить ручной расчёт: ответы из JSON/CSV или ввод с клавиатуры")
    p.add_argument("--batch", action="store_true",
                   help="статистика по диапазону вариантов")
    p.add_argument("--range", metavar="A-B", default=None,
                   help="диапазон вариантов для --batch, например 241-270")
    p.add_argument("--group", default="", help="название группы для заголовка отчёта")
    p.add_argument("--chart", metavar="PNG", default=None,
                   help="сохранить диаграмму распределения префиксов (нужен matplotlib)")
    p.add_argument("--export", choices=("md", "csv"), default=None,
                   help="экспортировать результаты в Markdown или CSV")
    p.add_argument("-o", "--output", metavar="ФАЙЛ", default=None,
                   help="файл для --export или --batch (по умолчанию вывод на экран)")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                   help="цветной вывод (по умолчанию auto, только в терминале)")
    p.add_argument("--convert-data", metavar="ВЫХОД.csv", default=None,
                   help="преобразовать список вариантов из --data в очищенный CSV")
    p.add_argument("--version", action="version", version=f"ipcalc {__version__}")
    return p


def _setup_console() -> None:
    """Чтобы русский текст не ломался в консоли Windows при перенаправлении."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except Exception:
                pass
    enable_windows_ansi()


def _write(text: str, output: str | None) -> None:
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text.rstrip("\n") + "\n", encoding="utf-8")
        print(f"Сохранено: {path}")
    else:
        print(text)


def _resolve_addresses(args) -> list[str]:
    addresses = list(args.addresses)
    if args.variant is not None:
        variants = load_variants(args.data or default_variants_path())
        if args.variant not in variants:
            raise IPCalcError(f"варианта {args.variant} нет в списке")
        if addresses:
            raise IPCalcError("укажите либо --variant, либо адреса, но не то и другое сразу")
        addresses = list(variants[args.variant])
    return addresses


def _parse_range(text: str | None, variants: dict) -> tuple[int, int]:
    if not text:
        return min(variants), max(variants)
    text = text.replace("–", "-").replace("—", "-")
    parts = text.split("-")
    if len(parts) != 2 or not all(x.strip().isdigit() for x in parts):
        raise IPCalcError(f"неверный диапазон «{text}», нужен формат 241-270")
    a, b = int(parts[0]), int(parts[1])
    return (a, b) if a <= b else (b, a)


def run_batch(args) -> int:
    variants = load_variants(args.data or default_variants_path())
    first, last = _parse_range(args.range, variants)
    items = collect(variants, first, last)
    if not items:
        raise IPCalcError(f"в диапазоне {first}-{last} нет вариантов")
    _write(markdown_report(items, first, last, args.group), args.output)
    if args.chart:
        Path(args.chart).parent.mkdir(parents=True, exist_ok=True)
        if save_chart(items, args.chart, first, last):
            print(f"Диаграмма сохранена: {args.chart}")
        else:
            print("matplotlib не установлен, диаграмма не построена "
                  "(pip install matplotlib)")
    return 0


def run_check(subnets: list[Subnet], source: str, pal: Palette) -> int:
    total = correct = 0
    if source:
        entries = load_answers_file(source)
    else:
        entries = []
        print("Введите свои ответы (пустая строка - пропустить поле).")
        for s in subnets:
            entry = {"cidr": s.cidr}
            print(f"\nАдрес {s.cidr}:")
            for key, name in FIELD_NAMES_RU.items():
                try:
                    value = input(f"  {name}: ").strip()
                except EOFError:
                    value = ""
                if value:
                    entry[key] = value
            entries.append(entry)

    by_cidr = {s.cidr.replace(" ", ""): s for s in subnets}
    for entry in entries:
        cidr = entry["cidr"]
        s = by_cidr.get(cidr)
        if s is None:
            try:
                s = calculate(cidr)
            except IPCalcError as e:
                print(f"Пропуск «{cidr}»: {e}")
                continue
        rows = compare(s, entry)
        print(pal(f"\n=== Проверка для {s.cidr} ===", "title"))
        for name, user, expected, ok in rows:
            mark = pal("верно", "ok") if ok else pal("неверно", "bad")
            line = f"  {name:<20} ваш ответ: {user:<16} {mark}"
            if not ok:
                line += f"   (правильно: {expected})"
            print(line)
            total += 1
            correct += ok
    print(f"\nИтого: {correct} из {total} верно")
    return 0 if correct == total else 1


def main(argv: list[str] | None = None) -> int:
    _setup_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    pal = Palette(color_enabled(args.color))

    try:
        if args.convert_data:
            variants = load_variants(args.data or default_variants_path())
            save_variants_csv(variants, args.convert_data)
            print(f"Сохранено вариантов: {len(variants)} -> {args.convert_data}")
            return 0

        if args.batch:
            return run_batch(args)

        addresses = _resolve_addresses(args)
        if not addresses:
            parser.print_help()
            return 2
        subnets = [calculate(a) for a in addresses]

        if args.export:
            text = to_markdown(subnets, args.variant) if args.export == "md" else to_csv(subnets)
            _write(text, args.output)
            return 0

        if args.check is not None:
            return run_check(subnets, args.check, pal)

        blocks = []
        for i, s in enumerate(subnets, 1):
            title = f"Устройство {i}" if len(subnets) > 1 else "Устройство"
            block = format_subnet(s, title, pal)
            if args.steps:
                block += "\n\n" + format_steps(s, pal)
            blocks.append(block)
        if len(subnets) == 2:
            blocks.append(format_pair_analysis(subnets[0], subnets[1], pal))
        print("\n\n".join(blocks))
        return 0
    except IPCalcError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 2
