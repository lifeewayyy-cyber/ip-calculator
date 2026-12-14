"""Типы адресов, сравнение двух сетей и схема их объединения."""

from dataclasses import dataclass

from .core import Subnet, ip_to_int, int_to_ip, prefix_to_mask


@dataclass(frozen=True)
class SpecialRange:
    cidr: str
    name: str
    rfc: str
    private: bool = False

    @property
    def network(self) -> int:
        return ip_to_int(self.cidr.split("/")[0])

    @property
    def prefix(self) -> int:
        return int(self.cidr.split("/")[1])

    @property
    def broadcast(self) -> int:
        return self.network | (prefix_to_mask(self.prefix) ^ 0xFFFFFFFF)


# Реестр специальных адресов IANA (RFC 6890)
SPECIAL_RANGES = [
    SpecialRange("0.0.0.0/8", "«эта сеть» (this network)", "RFC 1122"),
    SpecialRange("10.0.0.0/8", "частный диапазон", "RFC 1918", private=True),
    SpecialRange("100.64.0.0/10", "общее адресное пространство операторов (CGNAT)", "RFC 6598"),
    SpecialRange("127.0.0.0/8", "loopback", "RFC 1122"),
    SpecialRange("169.254.0.0/16", "link-local", "RFC 3927"),
    SpecialRange("172.16.0.0/12", "частный диапазон", "RFC 1918", private=True),
    SpecialRange("192.0.0.0/24", "назначения протоколов IETF", "RFC 6890"),
    SpecialRange("192.0.2.0/24", "документация (TEST-NET-1)", "RFC 5737"),
    SpecialRange("192.88.99.0/24", "6to4 relay anycast (устарел)", "RFC 7526"),
    SpecialRange("192.168.0.0/16", "частный диапазон", "RFC 1918", private=True),
    SpecialRange("198.18.0.0/15", "тестирование производительности", "RFC 2544"),
    SpecialRange("198.51.100.0/24", "документация (TEST-NET-2)", "RFC 5737"),
    SpecialRange("203.0.113.0/24", "документация (TEST-NET-3)", "RFC 5737"),
    SpecialRange("224.0.0.0/4", "multicast", "RFC 5771"),
    SpecialRange("240.0.0.0/4", "зарезервировано для будущего использования", "RFC 1112"),
]


def classify_address(ip: int) -> tuple[str, SpecialRange | None]:
    """Тип самого адреса: 'частный', 'специальный' или 'публичный'."""
    for rng in SPECIAL_RANGES:
        if rng.network <= ip <= rng.broadcast:
            return ("частный" if rng.private else "специальный"), rng
    return "публичный", None


def special_ranges_inside(subnet: Subnet) -> list[SpecialRange]:
    """Специальные диапазоны, которые сеть целиком содержит в себе."""
    return [r for r in SPECIAL_RANGES
            if subnet.network <= r.network and r.broadcast <= subnet.broadcast]


def special_ranges_touching(subnet: Subnet) -> list[SpecialRange]:
    """Специальные диапазоны, пересекающиеся с сетью (в т.ч. частично)."""
    return [r for r in SPECIAL_RANGES
            if subnet.network <= r.broadcast and r.network <= subnet.broadcast]


def relation(a: Subnet, b: Subnet) -> str:
    """Как соотносятся две сети: 'совпадают', 'вложена', 'не пересекаются'."""
    if a.network == b.network and a.broadcast == b.broadcast:
        return "совпадают"
    if a.contains(b) or b.contains(a):
        return "одна сеть вложена в другую"
    return "не пересекаются"


TRANSIT = "10.0.0.0/30"


def suggested_scheme(a: Subnet, b: Subnet, transit: str = TRANSIT) -> dict:
    """Минимальная маршрутизируемая схема: два маршрутизатора, транзит /30.

    Шлюз в каждой сети — первый адрес узла этой сети (он назначается
    интерфейсу маршрутизатора).
    """
    t_net = ip_to_int(transit.split("/")[0])
    return {
        "pc1": a.cidr,
        "pc2": b.cidr,
        "gw1": int_to_ip(a.first_host),
        "gw2": int_to_ip(b.first_host),
        "mask1": int_to_ip(a.mask),
        "mask2": int_to_ip(b.mask),
        "net1": a.network_cidr,
        "net2": b.network_cidr,
        "transit": transit,
        "transit_mask": "255.255.255.252",
        "r1_transit": int_to_ip(t_net + 1),
        "r2_transit": int_to_ip(t_net + 2),
    }


def cisco_configs(a: Subnet, b: Subnet) -> str:
    s = suggested_scheme(a, b)
    return f"""! ---------- R1 ----------
hostname R1
interface GigabitEthernet0/0
 description LAN1 {s['net1']}
 ip address {s['gw1']} {s['mask1']}
 no shutdown
interface GigabitEthernet0/1
 description Tranzit k R2 {s['transit']}
 ip address {s['r1_transit']} {s['transit_mask']}
 no shutdown
ip route {int_to_ip(b.network)} {s['mask2']} {s['r2_transit']}

! ---------- R2 ----------
hostname R2
interface GigabitEthernet0/0
 description LAN2 {s['net2']}
 ip address {s['gw2']} {s['mask2']}
 no shutdown
interface GigabitEthernet0/1
 description Tranzit k R1 {s['transit']}
 ip address {s['r2_transit']} {s['transit_mask']}
 no shutdown
ip route {int_to_ip(a.network)} {s['mask1']} {s['r1_transit']}"""


def scheme_ascii(a: Subnet, b: Subnet) -> str:
    """Схема объединения двух сетей через два маршрутизатора (транзит /30)."""
    s = suggested_scheme(a, b)
    W = 80
    left, right = 10, 69

    def put(row: list, col: int, text: str) -> None:
        for i, ch in enumerate(text):
            row[col + i] = ch

    def line() -> list:
        return [" "] * W

    def vline() -> list:
        r = line(); put(r, left, "|"); put(r, right, "|"); return r

    def center(col: int, text: str) -> int:
        return col - len(text) // 2

    rows = []
    r = line(); put(r, center(left, "[ ПК1 ]"), "[ ПК1 ]"); put(r, center(right, "[ ПК2 ]"), "[ ПК2 ]"); rows.append(r)
    r = line(); put(r, center(left, s["pc1"]), s["pc1"]); put(r, center(right, s["pc2"]), s["pc2"]); rows.append(r)
    rows.append(vline())
    r = line(); put(r, center(left, "[ SW1 ]"), "[ SW1 ]"); put(r, center(right, "[ SW2 ]"), "[ SW2 ]"); rows.append(r)
    rows.append(vline())
    r = line(); put(r, left - 9, "[ R1 ]   |"); put(r, right, "|   [ R2 ]"); rows.append(r)
    gw1 = f"G0/0 {s['gw1']}"; gw2 = f"G0/0 {s['gw2']}"
    r = line(); put(r, left + 2, gw1); put(r, right - 1 - len(gw2), gw2); rows.append(r)
    rows.append(vline())
    t1 = f"G0/1 {s['r1_transit']}/30"; t2 = f"{s['r2_transit']}/30 G0/1"
    link = "=========="
    inner = right - left - 1
    gap = inner - len(t1) - len(link) - len(t2)
    mid = t1 + " " * (gap // 2) + link + " " * (gap - gap // 2) + t2
    r = line(); put(r, left, "+--" + mid + "--+"); rows.append(r)
    cap = f"транзитная сеть {s['transit']}"
    r = line(); put(r, center((left + right) // 2, cap), cap); rows.append(r)
    return "\n".join("".join(r).rstrip() for r in rows)
