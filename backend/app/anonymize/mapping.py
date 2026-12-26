"""Random, consistent replacements for addresses and names.

What survives on purpose, because a diagnosis needs it and it identifies nobody:

* the kind of address (private range, public, link-local, loopback, multicast);
* that two addresses share a /24 (IPv4) or a /64 (IPv6), and .0 and .255;
* well-known group and protocol addresses (224.0.0.x, 01:80:c2:..., broadcast);
* the length of a name, and generic parts such as ``com``, ``local`` or ``_tcp``.

Public IPv4 addresses become addresses in 240.0.0.0/4, which is reserved and
belongs to nobody, and public IPv6 ones go to 2001:db8::/32 (documentation), so
a replacement can never point at a stranger's network.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import string
from typing import Dict, List, Set

MAX_PUBLIC_NETS = 900_000  # of the 983,040 /24 networks in 240.0.0.0-254.255.255.255
_LETTERS = string.ascii_lowercase
_ALNUM = string.ascii_lowercase + string.digits
# Last part of a name kept as is. Country suffixes are replaced: next to a time
# and a set of services they say more than a diagnosis needs.
GENERIC_SUFFIXES = frozenset({
    b"com", b"net", b"org", b"arpa", b"local", b"lan", b"home", b"internal", b"localdomain",
})
# Kept anywhere in a name: they name a mechanism, not a machine.
GENERIC_LABELS = frozenset({
    b"in-addr", b"ip6", b"_tcp", b"_udp", b"_tls", b"_sip", b"_sips", b"_ldap", b"_kerberos",
    b"_kpasswd", b"_gc", b"_msdcs", b"_sites", b"_dns-sd", b"_services", b"wpad", b"isatap",
})
_SEPARATORS = re.compile(rb"([^0-9A-Za-z_\-\x80-\xff]+)")
_MAC_TEXT = re.compile(rb"^[0-9A-Fa-f]{2}([-:.]?[0-9A-Fa-f]{2}){5}$")


class TooManyAddresses(Exception):
    pass


class _Pool:
    """/24 networks of one private range, handed out in random order."""

    def __init__(self, base: int, count: int) -> None:
        self._free: List[int] = []
        self._base = base
        self._count = count
        self._started = False

    def take(self) -> int:
        if not self._started:
            self._free = list(range(self._count))
            secrets.SystemRandom().shuffle(self._free)
            self._started = True
        return self._base + self._free.pop()


class Mapper:
    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)
        self._v4: Dict[bytes, bytes] = {}
        self._v6: Dict[bytes, bytes] = {}
        self._mac: Dict[bytes, bytes] = {}
        self._net4: Dict[int, int] = {}
        self._used_public: Set[int] = set()
        self._hosts: Dict[int, Dict[int, int]] = {}
        self._used_hosts: Dict[int, Set[int]] = {}
        self._low24: Dict[bytes, bytes] = {}
        self._used_low24: Set[bytes] = set()
        self._labels: Dict[bytes, bytes] = {}
        self._used_labels: Set[bytes] = set()
        # Base /24 number and size of each range; a network never changes range.
        self._pools = [
            (0x0A0000, 0x10000, _Pool(0x0A0000, 0x10000)),   # 10.0.0.0/8
            (0xAC1000, 0x1000, _Pool(0xAC1000, 0x1000)),     # 172.16.0.0/12
            (0xC0A800, 0x100, _Pool(0xC0A800, 0x100)),       # 192.168.0.0/16
            (0xA9FE00, 0x100, _Pool(0xA9FE00, 0x100)),       # 169.254.0.0/16
            (0x644000, 0x4000, _Pool(0x644000, 0x4000)),     # 100.64.0.0/10
        ]

    def token(self, kind: bytes, value: bytes, size: int) -> bytes:
        """Keyed hash: equal values give equal tokens, and nothing else is known."""
        return hmac.new(self._key, kind + b"\x00" + value, hashlib.sha256).digest()[:size]

    def text_token(self, kind: bytes, value: bytes, size: int = 8) -> bytes:
        return self.token(kind, value, 16).hex().encode()[:max(0, min(size, len(value)))]

    # -- addresses ---------------------------------------------------------
    def ipv4(self, addr: bytes) -> bytes:
        mapped = self._v4.get(addr)
        if mapped is None:
            if len(addr) != 4:
                raise ValueError("not an IPv4 address")
            mapped = self._v4[addr] = self._new_ipv4(addr)
        return mapped

    def _new_ipv4(self, addr: bytes) -> bytes:
        first = addr[0]
        if first == 127 or addr in (b"\x00" * 4, b"\xff" * 4):
            return addr
        if 224 <= first <= 239:
            if addr[:3] in (b"\xe0\x00\x00", b"\xe0\x00\x01") or addr == b"\xef\xff\xff\xfa":
                return addr
            return b"\xef" + self.token(b"group4", addr, 3)
        net = int.from_bytes(addr[:3], "big")
        new_net = self._net4.get(net)
        if new_net is None:
            new_net = self._net4[net] = self._new_net4(net)
        host = addr[3]
        if host not in (0, 255):
            hosts = self._hosts.setdefault(net, {})
            if host not in hosts:
                used = self._used_hosts.setdefault(net, set())
                pick = secrets.choice([h for h in range(1, 255) if h not in used])
                used.add(pick)
                hosts[host] = pick
            host = hosts[host]
        return new_net.to_bytes(3, "big") + bytes([host])

    def _new_net4(self, net: int) -> int:
        for base, count, pool in self._pools:
            if base <= net < base + count:
                return pool.take()
        if len(self._used_public) >= MAX_PUBLIC_NETS:
            raise TooManyAddresses()
        while True:
            pick = 0xF00000 + secrets.randbelow(0x0F0000)  # never 255.x.x.x
            if pick not in self._used_public:
                self._used_public.add(pick)
                return pick

    def _low(self, value: bytes) -> bytes:
        """Last 24 bits of an IPv6 address. Mapped on their own so that the
        solicited-node group of an address still matches it."""
        mapped = self._low24.get(value)
        if mapped is None:
            while True:
                mapped = secrets.token_bytes(3)
                if mapped not in self._used_low24:
                    break
            if len(self._used_low24) >= 8_000_000:
                raise TooManyAddresses()
            self._used_low24.add(mapped)
            self._low24[value] = mapped
        return mapped

    def ipv6(self, addr: bytes) -> bytes:
        mapped = self._v6.get(addr)
        if mapped is None:
            if len(addr) != 16:
                raise ValueError("not an IPv6 address")
            mapped = self._v6[addr] = self._new_ipv6(addr)
        return mapped

    def _new_ipv6(self, addr: bytes) -> bytes:
        if addr[:15] == b"\x00" * 15 and addr[15] in (0, 1):
            return addr
        if addr[:12] in (b"\x00" * 10 + b"\xff\xff", bytes.fromhex("0064ff9b") + b"\x00" * 8):
            return addr[:12] + self.ipv4(addr[12:])  # IPv4-mapped, NAT64
        if addr[0] == 0xFF:
            if addr[1] & 0xF0 == 0 and addr[2:13] == b"\x00" * 9 + b"\x01\xff":
                return addr[:13] + self._low(addr[13:])
            if addr[1] & 0xF0 == 0 and addr[2:12] == b"\x00" * 10 and \
                    addr[12:14] in (b"\x00\x00", b"\x00\x01"):
                return addr  # assigned by IANA; any other group is somebody's own
            return b"\xff" + bytes([addr[1] & 0x0F | 0x10]) + self.token(b"group6", addr, 14)
        prefix, host = addr[:8], addr[8:]
        if addr[0] == 0xFE and addr[1] & 0xC0 == 0x80:
            new_prefix = b"\xfe\x80" + b"\x00" * 6
        elif addr[0] & 0xFE == 0xFC:
            new_prefix = b"\xfd" + self.token(b"net6", prefix, 7)
        else:
            new_prefix = b"\x20\x01\x0d\xb8" + self.token(b"net6", prefix, 4)
        if host == b"\x00" * 8:
            return new_prefix + host  # the network itself (router advertisements)
        return new_prefix + self.token(b"host6", host[:5], 5) + self._low(host[5:])

    def mac(self, addr: bytes) -> bytes:
        mapped = self._mac.get(addr)
        if mapped is None:
            if len(addr) != 6:
                raise ValueError("not a MAC address")
            mapped = self._mac[addr] = self._new_mac(addr)
        return mapped

    def _new_mac(self, addr: bytes) -> bytes:
        if addr in (b"\x00" * 6, b"\xff" * 6):
            return addr
        if addr[:5] == b"\x01\x80\xc2\x00\x00" or addr in (
                b"\x01\x00\x0c\xcc\xcc\xcc", b"\x01\x00\x0c\xcc\xcc\xcd"):
            return addr
        # Virtual router MACs of VRRP and HSRP carry only the group number.
        if addr[:5] in (b"\x00\x00\x5e\x00\x01", b"\x00\x00\x0c\x07\xac"):
            return addr
        if addr[:3] == b"\x01\x00\x5e":  # IPv4 group: only 23 bits of the address
            if addr[3:5] in (b"\x00\x00", b"\x00\x01") or addr == b"\x01\x00\x5e\x7f\xff\xfa":
                return addr
            tail = self.token(b"groupmac", addr, 3)
            return addr[:3] + bytes([tail[0] & 0x7F]) + tail[1:]
        if addr[:2] == b"\x33\x33":  # IPv6 group: its last 32 bits
            if addr[2] == 0xFF:
                return addr[:3] + self._low(addr[3:])
            if addr[2:4] in (b"\x00\x00", b"\x00\x01"):
                return addr
            return addr[:2] + self.token(b"groupmac", addr, 4)
        # Locally administered; the multicast bit is the original's.
        return bytes([0x02 | addr[0] & 1]) + self.token(b"mac", addr, 5)

    # -- names -------------------------------------------------------------
    def label(self, label: bytes, last: bool = False) -> bytes:
        """One part of a name, replaced by random text of the same length."""
        label = label.lower()
        if label in GENERIC_LABELS or (last and label in GENERIC_SUFFIXES):
            return label
        mapped = self._labels.get(label)
        if mapped is None:
            size = len(label)
            if size == 0:
                return label
            for _ in range(200):
                mapped = (secrets.choice(_LETTERS) + "".join(
                    secrets.choice(_ALNUM) for _ in range(size - 1))).encode()
                if mapped not in self._used_labels and mapped != label:
                    break
            # Very short parts can run out of combinations and repeat.
            assert mapped is not None
            self._used_labels.add(mapped)
            self._labels[label] = mapped
        return mapped

    def labels(self, parts: List[bytes], complete: bool = True) -> List[bytes]:
        """The parts of a DNS name; ``complete`` when the last one ends it."""
        final = len(parts) - 1 if complete and len(parts) > 1 else -1
        return [self.label(part, last=index == final) for index, part in enumerate(parts)]

    def name(self, name: bytes) -> bytes:
        """A host name in text form, with the same length."""
        return b".".join(self.labels(name.split(b".")))

    def identity(self, value: bytes) -> bytes:
        """A user name or station id: each word replaced, separators kept."""
        if _MAC_TEXT.match(value):
            digits = bytes(c for c in value if c not in b"-:.")
            new = iter(self.mac(bytes.fromhex(digits.decode())).hex().encode())
            return bytes(c if c in b"-:." else next(new) for c in value)
        words = _SEPARATORS.split(value)
        # Separators are punctuation; anything unprintable is replaced as well.
        return b"".join(
            self.label(word) if index % 2 == 0 else re.sub(rb"[^ -~]", b"?", word)
            for index, word in enumerate(words))
