"""Reads a Wireshark display filter and reports every field it uses.

``check_filter`` (fields.py) decides with it what a filter may ask while packet
content is off. It accepts only the syntax it understands and refuses the rest:
searching the text for forbidden shapes let through every spelling nobody had
thought of ("50:41 == data", "len(data) > 5", ".data.data", "data#1 == 50").

A protocol name on its own ("tcp", "data") only asks whether the protocol is
there. In any other position, on either side of a comparison, inside a
function, a set or an operation, it stands for the protocol's raw bytes.
"""
from __future__ import annotations

import re
from typing import Callable, List, Optional, Tuple


class FilterRefused(Exception):
    """The filter may not be used; the message says why."""


# Deep enough for any filter a person writes; keeps the recursion bounded.
_MAX_DEPTH = 30

# A literal ends where a word would end, or at the ".." of a range.
_END = r"(?![\w:-]|\.(?!\.))"
_LITERALS = (
    r"\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?Z?)?",  # date and time
    r"\d+(?:\.\d+){3}(?:/\d+)?",                                  # IPv4, with its prefix
    r"[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5,7}",                    # MAC, EUI-64
    r"[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}",                     # MAC, Cisco style
    # Bytes, MAC and IPv6. Never a lone ":" at either end: next to it a word
    # such as "fc" could still be read as the protocol of that name.
    r"(?:[0-9A-Fa-f]+|:)(?::[0-9A-Fa-f]*)*:(?:[0-9A-Fa-f]+(?:\.\d+){0,3}|(?<=::))(?:/\d+)?",
    r"0[xX][0-9A-Fa-f]+", r"0[bB][01]+",
    r"\d+(?:\.\d+)?(?:[eE][+-]?\d+)?",
)
_TOKEN = re.compile(
    r"(?P<space>[ \t]+)"
    r"|(?P<string>[rR]?\"(?:\\.|[^\"\\])*\"|'(?:\\.[0-9A-Fa-f]{0,8}|[^'\\])')"
    r"|(?P<literal>(?:%s)%s)"
    # Wireshark allows a leading dot: ".tcp.port" is "tcp.port".
    r"|\.?(?P<word>[A-Za-z0-9_][\w-]*(?:\.[\w-]+)*)"
    r"|(?P<op>\.\.|===|!==|==|!=|<=|>=|&&|\|\||\^\^|[<>!&+*/%%(){},#-])"
    % ("|".join(_LITERALS), _END),
    re.ASCII,
)

_LOGIC = {"&&", "||", "^^", "and", "or", "xor"}
_COMPARE = {"===", "!==", "==", "!=", "<=", ">=", "<", ">", "eq", "ne", "gt", "lt", "ge", "le",
            "any_eq", "all_eq", "any_ne", "all_ne"}
_ARITHMETIC = {"+", "-", "*", "/", "%", "&", "bitand", "bitwise_and"}
# Functions of the filter language; their arguments are checked like the rest.
_FUNCTIONS = {"len", "count", "upper", "lower", "string", "vals", "dec", "hex", "float", "double",
              "max", "min", "abs"}

_Token = Tuple[str, str]
_CLOSE = {"(": ")", "{": "}"}


def _tokens(text: str) -> List[_Token]:
    tokens: List[_Token] = []
    pos = 0
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        if not match:
            char = text[pos]
            if char in "[~":
                raise FilterRefused("byte-level operators (contains, matches, ~, slices) need packet content")
            if char == "@":
                raise FilterRefused("@ reads the raw bytes of a field, which need packet content")
            if char == "$":
                raise FilterRefused("macros and field references ($) are not available without packet content")
            raise FilterRefused("cannot read the filter at %r" % text[pos:pos + 20])
        pos = match.end()
        kind = match.lastgroup or ""
        value = match.group(kind)
        if kind == "word" and value.lower() in ("contains", "matches"):
            raise FilterRefused("byte-level operators (contains, matches, ~, slices) need packet content")
        if kind != "space":
            tokens.append((kind, value))
    return tokens


class _Reader:
    """Recursive descent over the tokens. ``check`` gets every dotted field."""

    def __init__(self, tokens: List[_Token], check: Callable[[str, bool], None]) -> None:
        self.tokens = tokens
        self.check = check
        self.pos = 0
        self.depth = 0

    # -- token helpers --
    def peek(self, ahead: int = 0) -> _Token:
        index = self.pos + ahead
        return self.tokens[index] if index < len(self.tokens) else ("end", "")

    def at(self, *values: str) -> bool:
        kind, value = self.peek()
        return kind in ("op", "word") and value.lower() in values

    def take(self, *values: str) -> bool:
        if self.at(*values):
            self.pos += 1
            return True
        return False

    def expect(self, value: str) -> None:
        if not self.take(value):
            raise self.unreadable()

    def unreadable(self) -> FilterRefused:
        kind, value = self.peek()
        return FilterRefused("cannot read the filter at %s" % (repr(value) if kind != "end" else "its end"))

    def nested(self, opening: str, read: Callable[[], object]) -> None:
        self.expect(opening)
        self.depth += 1
        if self.depth > _MAX_DEPTH:
            raise FilterRefused("the filter has too many nested parentheses")
        read()
        self.depth -= 1
        self.expect(_CLOSE[opening])

    # -- grammar --
    def filter(self) -> None:
        self.test()
        while self.take(*_LOGIC):
            self.test()

    def test(self) -> None:
        while self.take("!", "not"):
            pass
        if self.at("("):
            self.nested("(", self.filter)
        else:
            self.comparison()

    def comparison(self) -> None:
        # "any"/"all" quantify the comparison that follows.
        quantified = self.at("any", "all") and self.peek(1)[0] != "end" and self.take("any", "all")
        alone = self.operation()
        compared = False
        while True:
            if self.take(*_COMPARE):
                self.value(self.operation())
            elif self.at("in") or (self.at("not", "!") and self.peek(1)[1].lower() == "in"):
                self.take("not", "!")
                self.expect("in")
                self.nested("{", self.members)
            else:
                break
            compared = True
        if quantified or compared:
            self.value(alone)
        elif alone:
            self.check(alone, False)

    def members(self) -> None:
        while True:
            self.value(self.operation())
            if self.take(".."):
                self.value(self.operation())
            if not self.take(","):
                return

    def operation(self) -> Optional[str]:
        """Read operands joined by arithmetic; the name if it is a lone field."""
        name = self.operand()
        while self.take(*_ARITHMETIC):
            self.value(name)
            self.value(self.operand())
            name = None
        return name

    def operand(self) -> Optional[str]:
        while self.take("-", "+"):
            pass
        kind, value = self.peek()
        if kind in ("string", "literal"):
            self.pos += 1
            return None
        if self.at("{"):
            self.nested("{", lambda: self.value(self.operation()))
            return None
        if kind != "word":
            raise self.unreadable()
        self.pos += 1
        if self.at("("):
            if value.lower() not in _FUNCTIONS:
                raise FilterRefused("unknown filter function %s" % value)
            self.nested("(", self.arguments)
            return None
        if self.take("#"):  # the n-th occurrence of the field in the packet
            self.take("-")
            if self.peek()[0] != "literal":
                raise self.unreadable()
            self.pos += 1
        return value

    def arguments(self) -> None:
        self.value(self.operation())
        while self.take(","):
            self.value(self.operation())

    def value(self, name: Optional[str]) -> None:
        if name and name.lower() not in ("true", "false"):
            self.check(name, True)


def read_filter(text: str, check: Callable[[str, bool], None]) -> None:
    """Call ``check(name, compared)`` for each field or protocol in ``text``.

    ``compared`` is False when the filter only asks whether it is present.
    Raises FilterRefused, or whatever ``check`` raises.
    """
    tokens = _tokens(text)
    if not tokens:
        return
    reader = _Reader(tokens, check)
    reader.filter()
    if reader.peek()[0] != "end":
        raise reader.unreadable()
