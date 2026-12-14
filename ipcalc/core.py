"""Расчёт параметров IPv4-сети.

Все вычисления сделаны через побитовые операции над целым числом,
без модуля ipaddress (он используется только в тестах для проверки).
"""

MASK32 = 0xFFFFFFFF


class IPCalcError(ValueError):
    """Неверный адрес или префикс."""


def ip_to_int(ip: str) -> int:
    """'192.168.1.10' -> 3232235786. Заодно проверяет формат адреса."""
    parts = ip.strip().split(".")
    if len(parts) != 4:
        raise IPCalcError(f"«{ip}»: в IPv4-адресе должно быть 4 октета")
    value = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise IPCalcError(f"«{ip}»: неверный октет «{part}»")
        octet = int(part)
        if octet > 255:
            raise IPCalcError(f"«{ip}»: октет {octet} больше 255")
        value = (value << 8) | octet
    return value


def int_to_ip(value: int) -> str:
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def int_to_bin(value: int) -> str:
    bits = f"{value:032b}"
    return ".".join(bits[i:i + 8] for i in range(0, 32, 8))


def split_bits(value: int, prefix: int, sep: str = "|") -> str:
    """Двоичная запись с разделителем '|' на границе сети и узла."""
    bits = f"{value:032b}"
    out = []
    for i, bit in enumerate(bits):
        if i > 0 and i % 8 == 0:
            out.append(".")
        if i == prefix and sep:
            out.append(sep)
        out.append(bit)
    if prefix == 32 and sep:
        out.append(sep)
    return "".join(out)


def prefix_to_mask(prefix: int) -> int:
    """/24 -> 255.255.255.0 в виде числа."""
    if not 0 <= prefix <= 32:
        raise IPCalcError(f"префикс /{prefix} вне диапазона 0..32")
    return (((1 << prefix) - 1) << (32 - prefix)) & MASK32


def mask_to_prefix(mask: int) -> int:
    bits = f"{mask:032b}"
    if "01" in bits:
        raise IPCalcError(f"маска {int_to_ip(mask)} не является непрерывной")
    return bits.count("1")


def parse_cidr(text: str) -> tuple[int, int]:
    """Разбирает 'a.b.c.d/n' или 'a.b.c.d/m.m.m.m'."""
    text = text.strip()
    if "/" not in text:
        raise IPCalcError(f"«{text}»: нужен формат адрес/префикс, например 192.168.1.10/24")
    ip_part, prefix_part = text.split("/", 1)
    ip = ip_to_int(ip_part)
    prefix_part = prefix_part.strip()
    if "." in prefix_part:  # префикс задан маской
        prefix = mask_to_prefix(ip_to_int(prefix_part))
    else:
        if not prefix_part.isdigit():
            raise IPCalcError(f"«{text}»: неверный префикс «{prefix_part}»")
        prefix = int(prefix_part)
        if prefix > 32:
            raise IPCalcError(f"«{text}»: префикс /{prefix} больше /32")
    return ip, prefix


def format_cidr(ip: int, prefix: int) -> str:
    return f"{int_to_ip(ip)}/{prefix}"


class Subnet:
    """Адрес с префиксом и все посчитанные по нему параметры сети."""

    def __init__(self, ip: int, prefix: int):
        self.ip = ip
        self.prefix = prefix
        self.mask = prefix_to_mask(prefix)
        self.wildcard = self.mask ^ MASK32
        self.network = ip & self.mask
        self.broadcast = self.network | self.wildcard
        self.host_bits = 32 - prefix
        self.total_addresses = 1 << self.host_bits

    @property
    def host_count(self) -> int:
        if self.prefix == 32:
            return 1
        if self.prefix == 31:          # RFC 3021: оба адреса можно назначать
            return 2
        return self.total_addresses - 2

    @property
    def first_host(self) -> int:
        return self.network if self.prefix >= 31 else self.network + 1

    @property
    def last_host(self) -> int:
        return self.broadcast if self.prefix >= 31 else self.broadcast - 1

    @property
    def has_broadcast(self) -> bool:
        # у /31 и /32 широковещательного адреса нет (RFC 3021)
        return self.prefix <= 30

    @property
    def cidr(self) -> str:
        return format_cidr(self.ip, self.prefix)

    @property
    def network_cidr(self) -> str:
        return format_cidr(self.network, self.prefix)

    @property
    def is_network_address(self) -> bool:
        return self.ip == self.network

    @property
    def is_broadcast_address(self) -> bool:
        return self.has_broadcast and self.ip == self.broadcast

    def contains(self, other: "Subnet") -> bool:
        return self.network <= other.network and other.broadcast <= self.broadcast

    def overlaps(self, other: "Subnet") -> bool:
        return self.network <= other.broadcast and other.network <= self.broadcast

    def as_dict(self) -> dict:
        return {
            "ip": int_to_ip(self.ip),
            "mask": int_to_ip(self.mask),
            "network": int_to_ip(self.network),
            "first_host": int_to_ip(self.first_host),
            "last_host": int_to_ip(self.last_host),
            "broadcast": int_to_ip(self.broadcast),
            "hosts": str(self.host_count),
        }


def calculate(cidr: str) -> Subnet:
    ip, prefix = parse_cidr(cidr)
    return Subnet(ip, prefix)


def hosts_formula(prefix: int) -> str:
    """Строка вида '2^17 - 2 = 131070'."""
    s = Subnet(0, prefix)
    bits = 32 - prefix
    if prefix == 32:
        return "1 (один адрес, /32)"
    if prefix == 31:
        return "2^1 = 2 (RFC 3021, оба адреса используются)"
    return f"2^{bits} - 2 = {s.host_count}"
