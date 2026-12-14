"""Тесты ядра: сверка ручных побитовых вычислений с модулем ipaddress."""

import ipaddress
import random
import unittest

from ipcalc.core import (IPCalcError, Subnet, calculate, int_to_bin, ip_to_int,
                         int_to_ip, mask_to_prefix, parse_cidr, prefix_to_mask,
                         split_bits)


class TestVariant245(unittest.TestCase):
    def test_device1(self):
        s = calculate("163.166.156.30/15")
        self.assertEqual(int_to_ip(s.mask), "255.254.0.0")
        self.assertEqual(int_to_ip(s.network), "163.166.0.0")
        self.assertEqual(int_to_ip(s.first_host), "163.166.0.1")
        self.assertEqual(int_to_ip(s.last_host), "163.167.255.254")
        self.assertEqual(int_to_ip(s.broadcast), "163.167.255.255")
        self.assertEqual(s.host_count, 131070)
        self.assertEqual(int_to_bin(s.network), "10100011.10100110.00000000.00000000")
        self.assertEqual(split_bits(s.ip, s.prefix), "10100011.1010011|0.10011100.00011110")

    def test_device2(self):
        s = calculate("61.14.166.19/20")
        self.assertEqual(int_to_ip(s.mask), "255.255.240.0")
        self.assertEqual(int_to_ip(s.network), "61.14.160.0")
        self.assertEqual(int_to_ip(s.first_host), "61.14.160.1")
        self.assertEqual(int_to_ip(s.last_host), "61.14.175.254")
        self.assertEqual(int_to_ip(s.broadcast), "61.14.175.255")
        self.assertEqual(s.host_count, 4094)
        self.assertEqual(split_bits(s.ip, s.prefix), "00111101.00001110.1010|0110.00010011")


class TestConversions(unittest.TestCase):
    def test_roundtrip(self):
        for ip in ("0.0.0.0", "255.255.255.255", "192.168.1.1", "10.0.0.255"):
            self.assertEqual(int_to_ip(ip_to_int(ip)), ip)
            self.assertEqual(ip_to_int(ip), int(ipaddress.IPv4Address(ip)))

    def test_masks(self):
        for p in range(33):
            mask = prefix_to_mask(p)
            self.assertEqual(int_to_ip(mask), str(ipaddress.IPv4Network(f"0.0.0.0/{p}").netmask))
            self.assertEqual(mask_to_prefix(mask), p)

    def test_bad_input(self):
        for bad in ("1.2.3", "300.1.1.1/8", "1.2.3.4/33", "1.2.3.4", "a.b.c.d/8",
                    "1.2.3.04/8", "10.0.0.1/255.0.255.0"):
            with self.assertRaises(IPCalcError, msg=bad):
                parse_cidr(bad)

    def test_dotted_mask(self):
        self.assertEqual(parse_cidr("192.168.1.10/255.255.255.0"), (ip_to_int("192.168.1.10"), 24))


class TestEdgePrefixes(unittest.TestCase):
    def test_31(self):
        s = calculate("10.1.2.3/31")
        self.assertEqual(int_to_ip(s.network), "10.1.2.2")
        self.assertEqual(int_to_ip(s.broadcast), "10.1.2.3")
        self.assertEqual(int_to_ip(s.first_host), "10.1.2.2")
        self.assertEqual(int_to_ip(s.last_host), "10.1.2.3")
        self.assertEqual(s.host_count, 2)
        self.assertFalse(s.has_broadcast)

    def test_32(self):
        s = calculate("10.1.2.3/32")
        self.assertEqual(int_to_ip(s.network), "10.1.2.3")
        self.assertEqual(s.host_count, 1)
        self.assertEqual(s.first_host, s.last_host)

    def test_0(self):
        s = calculate("8.8.8.8/0")
        self.assertEqual(int_to_ip(s.mask), "0.0.0.0")
        self.assertEqual(int_to_ip(s.network), "0.0.0.0")
        self.assertEqual(int_to_ip(s.broadcast), "255.255.255.255")
        self.assertEqual(s.host_count, 2 ** 32 - 2)

    def test_separator_on_octet_boundary(self):
        self.assertEqual(split_bits(ip_to_int("192.168.1.10"), 24),
                         "11000000.10101000.00000001.|00001010")
        self.assertEqual(split_bits(0, 0), "|00000000.00000000.00000000.00000000")
        self.assertEqual(split_bits(0, 32), "00000000.00000000.00000000.00000000|")


class TestCrossCheckIpaddress(unittest.TestCase):
    def test_random_addresses(self):
        rnd = random.Random(245)
        for _ in range(5000):
            ip = rnd.getrandbits(32)
            prefix = rnd.randint(0, 32)
            cidr = f"{int_to_ip(ip)}/{prefix}"
            s = Subnet(ip, prefix)
            net = ipaddress.IPv4Interface(cidr).network
            self.assertEqual(s.mask, int(net.netmask), cidr)
            self.assertEqual(s.network, int(net.network_address), cidr)
            self.assertEqual(s.broadcast, int(net.broadcast_address), cidr)
            first = int(net[1]) if prefix <= 30 else int(net[0])  # ipaddress сам учитывает /31 и /32
            last = int(net.broadcast_address) if prefix >= 31 else int(net.broadcast_address) - 1
            expected = net.num_addresses if prefix >= 31 else net.num_addresses - 2
            self.assertEqual(s.host_count, expected, cidr)
            self.assertEqual(s.first_host, first, cidr)
            self.assertEqual(s.last_host, last, cidr)


if __name__ == "__main__":
    unittest.main()
