"""Bounded, read-only MySQL protocol decoding for the passive capture proxy.

Wire references for optional query attributes and the two bitmap offsets:
https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_stmt_execute.html
https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_query.html
"""

import math
import struct
from dataclasses import dataclass, field

CLIENT_DEPRECATE_EOF = 0x01000000
CLIENT_QUERY_ATTRIBUTES = 0x08000000
CLIENT_FOUND_ROWS = 0x00000002
PARAMETER_COUNT_AVAILABLE = 0x08
INTEGER_TYPES = {1: 1, 2: 2, 3: 4, 8: 8, 9: 4, 13: 2}
STRING_TYPES = {0, 15, 16, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255}
BLOB_TYPES = {16, 249, 250, 251, 252, 255}


class Packet:
    def __init__(self, data, pos=0):
        self.data, self.pos = data, pos

    def take(self, size):
        end = self.pos + size
        if end > len(self.data):
            raise ValueError("short MySQL packet")
        data = self.data[self.pos : end]
        self.pos = end
        return data

    def uint(self, size=1):
        return int.from_bytes(self.take(size), "little")

    def length(self):
        tag = self.uint()
        if tag < 251:
            return tag
        if tag in (252, 253, 254):
            return self.uint({252: 2, 253: 3, 254: 8}[tag])
        raise ValueError("invalid length")

    def string(self):
        return self.take(self.length())

    def text(self):
        return self.data[self.pos :].decode("utf-8", "replace").strip()


@dataclass
class Statement:
    sql: str
    num_params: int
    num_cols: int
    types: list = field(default_factory=list)


def parse_column(payload):
    p = Packet(payload)
    _, schema, table, original, name, org_name = [
        p.string().decode("utf-8", "replace") for _ in range(6)
    ]
    p.length()
    charset = p.uint(2)
    p.take(4)
    return dict(
        schema=schema,
        table=table,
        org_table=original,
        name=name,
        org_name=org_name,
        charset=charset,
        type=p.uint(),
        flags=p.uint(2),
    )


def _binary(p, kind, unsigned):
    if kind in INTEGER_TYPES:
        return int.from_bytes(p.take(INTEGER_TYPES[kind]), "little", signed=not unsigned)
    if kind == 6:
        return None
    if kind in (4, 5):
        val = struct.unpack("<f" if kind == 4 else "<d", p.take(4 if kind == 4 else 8))[0]
        return val if math.isfinite(val) else str(val)
    if kind in STRING_TYPES:
        return p.string()
    if kind in (7, 10, 12):  # TIMESTAMP, DATE, DATETIME
        size = p.uint()
        if size not in (0, 4, 7, 11):
            raise ValueError("invalid temporal field")
        date = f"{p.uint(2):04}-{p.uint():02}-{p.uint():02}" if size else "0000-00-00"
        if size >= 7:
            date += f" {p.uint():02}:{p.uint():02}:{p.uint():02}"
        elif kind != 10:
            date += " 00:00:00"
        if size == 11:
            date += f".{p.uint(4):06}"
        return date
    raise ValueError(f"unsupported binary type {kind}")


def _null(bitmap, bit):
    return bitmap[bit // 8] & (1 << (bit % 8))


def _parameters(p, count, types, named):
    if not count:
        return []
    bitmap = p.take((count + 7) // 8)
    if p.uint():
        types.clear()
        for _ in range(count):
            types.append((p.uint(), bool(p.uint() & 0x80)))
            if named:
                p.string()  # names also occur for anonymous parameters
    if len(types) != count:
        raise ValueError("missing parameter types")
    values = []
    for i, (kind, unsigned) in enumerate(types):
        val = None if _null(bitmap, i) else _binary(p, kind, unsigned)
        if isinstance(val, bytes):
            try:
                val = val.decode("utf-8")
            except UnicodeDecodeError:
                val = "0x" + val.hex()
        values.append(val)
    return values


def parse_execute(payload, stmt, query_attributes=False):
    p = Packet(payload, 5)
    flags = p.uint()
    p.take(4)  # iteration count
    count = stmt.num_params
    if query_attributes and (count or flags & PARAMETER_COUNT_AVAILABLE):
        count = p.length()
    if count < stmt.num_params:
        raise ValueError("too few parameters")
    return _parameters(p, count, stmt.types, query_attributes)[: stmt.num_params]


def parse_query(payload, query_attributes=False):
    p = Packet(payload, 1)
    if query_attributes:
        count = p.length()
        p.length()  # parameter set count
        _parameters(p, count, [], True)
    return p.text()


def decode_row(payload, columns, binary=False):
    """Return nulls as None, omitting unavailable, binary or invalid UTF-8 cells."""
    p = Packet(payload)
    if binary:
        if p.uint() != 0:
            raise ValueError("invalid binary row")
        bitmap = p.take((len(columns) + 2 + 7) // 8)
    result = {}
    for i, col in enumerate(columns):
        kind = col["type"]
        if binary:
            val = None if _null(bitmap, i + 2) else _binary(p, kind, col["flags"] & 32)
        elif p.data[p.pos : p.pos + 1] == b"\xfb":
            p.take(1)
            val = None
        else:
            val = p.string()
        if isinstance(val, bytes):
            if (kind in BLOB_TYPES and col["charset"] == 63) or b"\0" in val:
                continue
            try:
                val = val.decode("utf-8")
            except UnicodeDecodeError:
                continue
        key = col.get("row_key", col["name"])
        result[key] = None if val is None else str(val)[:256]
    return result
