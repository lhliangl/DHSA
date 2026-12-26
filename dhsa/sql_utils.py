"""Small MySQL analysis helpers. Rendered SQL is display data only.

Identifiers are folded to lower case and table names are unqualified. Pass
a replacement collection to boilerplate_tables to change the exact-name filter,
including an empty collection to disable table filtering. No substring matches.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

import sqlparse

AUDIT_TABLES = frozenset(
    {
        "audit_logs",
        "audit_log",
        "logs",
        "activity_log",
        "action_logs",
        "sys_oper_log",
        "sys_logininfor",
        "syslog",
    }
)
# Application-specific syslog tables (e.g. phpns_syslog) share the audit role.
AUDIT_TABLE_SUFFIXES = ("_syslog",)
SESSION_TABLES = frozenset({"sessions", "session", "django_session", "php_sessions"})
BOILERPLATE_TABLES = AUDIT_TABLES | SESSION_TABLES
WRITES = {"INSERT", "UPDATE", "DELETE", "REPLACE"}


def _table_name(name):
    return str(name).split(".")[-1].strip("`").lower()


def is_audit_table(name):
    """True for audit/syslog tables, including ``*_syslog`` variants."""
    table = _table_name(name)
    return table in AUDIT_TABLES or table.endswith(AUDIT_TABLE_SUFFIXES)


def is_boilerplate_table(name, boilerplate_tables=BOILERPLATE_TABLES):
    """Exact-name boilerplate filter plus the generic audit/syslog family.

    Suffix matching only applies while audit tables are part of the caller's
    collection, so passing an empty or custom collection still disables it.
    """
    table = _table_name(name)
    names = {_table_name(t) for t in boilerplate_tables}
    if table in names:
        return True
    return bool(names & AUDIT_TABLES) and table.endswith(AUDIT_TABLE_SUFFIXES)
# Keep quotes and comments opaque even if they contain SQL punctuation.
_TOKEN = re.compile(
    r"""
    (?P<comment>/\*.*?\*/|\#[^\r\n]*|--(?=\s|$)[^\r\n]*)
    |(?P<string>'(?:\\.|''|[^'\\])*'|"(?:\\.|""|[^"\\])*")
    |(?P<ident>`(?:``|[^`])*`)
    |(?P<number>0x[\da-f]+|(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?)
    |(?P<word>[@$\w]+)
    |(?P<op><=>|<>|!=|>=|<=|:=|\S)
""",
    re.X | re.S | re.I,
)
_NUMBER = re.compile(r"[+-]?(?:0x[\da-f]+|(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?)$", re.I)
_NAME = re.compile(r"[\w$@]+$")


def _tokens(sql):
    out = []
    for match in _TOKEN.finditer(sql):
        token, kind = match.group(), match.lastgroup
        if kind == "comment":
            continue
        if (
            kind == "number"
            and out
            and out[-1] in ("-", "+")
            and (len(out) == 1 or out[-2] in ("=", "<", ">", ">=", "<=", "<>", "!=", ",", "("))
        ):
            token = out.pop() + token
        if kind == "word":
            token = token.upper()
        out.append(token)
    return out


def _name(token):
    return token.strip("`").replace("``", "`").lower()


def _value(token):
    if token[:1] in ("'", '"'):
        s = token[1:-1].replace(token[0] * 2, token[0])
        escapes = {"0": "\0", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a", "b": "\b"}
        return re.sub(r"\\(.)", lambda m: escapes.get(m[1], m[1]), s, flags=re.S)
    if _NUMBER.fullmatch(token) or token in ("TRUE", "FALSE"):
        return token
    return None


def _quote(x):
    if x is None:
        return "NULL"
    if isinstance(x, (int, float)) and not isinstance(x, bool):
        return str(x)
    s = str(x).replace("\\", "\\\\").replace("'", "''")
    return "'" + s.replace("\0", "\\0").replace("\n", "\\n").replace("\r", "\\r") + "'"


def render_sql(sql, bound_params=()):
    """Only replace unquoted parameter markers. Never execute the output."""
    values = iter(bound_params or ())

    def replace(m):
        if m.group() != "?":
            return m.group()
        try:
            return _quote(next(values))
        except StopIteration:
            return "?"

    return _TOKEN.sub(replace, sql)


@lru_cache(maxsize=1024)
def normalize_sql_template(sql):
    """Canonicalize spacing, identifiers and constants, retaining column order."""
    try:
        # The lexer avoids parser grouping depth limits on large IN lists.
        source = "".join(
            " " if t in sqlparse.tokens.Comment else s for t, s in sqlparse.lexer.tokenize(sql or "")
        )
    except (ValueError, TypeError, RecursionError, sqlparse.exceptions.SQLParseError):
        source = sql or ""
    parts = []
    for token in _tokens(source):
        if _value(token) is not None or token == "NULL":
            token = "?"
        elif token.startswith("`"):
            token = _name(token).upper()
        parts.append(token)
    result = " ".join(parts).rstrip(" ;")
    result = re.sub(r"\bIN \( \?(?: , \?)* \)", "IN ( ? )", result)
    result = re.sub(r"\bVALUES (\( \?(?: , \?)* \))(?: , \1)+", r"VALUES \1", result)
    return result


def _verb(tokens):
    if not tokens:
        return ""
    if tokens[0] == "WITH":
        depth = 0
        for t in tokens:
            depth += (t == "(") - (t == ")")
            if not depth and t in WRITES | {"SELECT"}:
                return t
    return tokens[0]


def op_type(sql):
    tokens = _tokens(sql or "")
    verb = _verb(tokens)
    if verb in WRITES | {"SELECT"}:
        return "INSERT" if verb == "REPLACE" else verb
    if (
        verb in {"BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE"}
        or (tokens[:2] == ["START", "TRANSACTION"])
        or (verb == "SET" and any(t.endswith("AUTOCOMMIT") for t in tokens))
    ):
        return "TX"
    if verb in {"SET", "SHOW", "USE", "DESCRIBE", "DESC", "EXPLAIN", "RESET"}:
        return "META"
    return "OTHER"


_END = {
    "WHERE",
    "GROUP",
    "ORDER",
    "LIMIT",
    "HAVING",
    "UNION",
    "FOR",
    "SET",
    "ON",
    "JOIN",
    "INNER",
    "LEFT",
    "RIGHT",
    "CROSS",
    "OUTER",
    "USING",
    "VALUES",
    "VALUE",
    "SELECT",
    "AS",
    "RETURNING",
    "NATURAL",
    "STRAIGHT_JOIN",
    "LOCK",
}


def _tables(tokens):
    """Return primary references in source order and a simple alias map."""
    names, aliases = [], {}
    from_depths = set()
    depth = 0
    verb = _verb(tokens)
    for i, t in enumerate(tokens):
        if t == "(":
            depth += 1
        if t == ")":
            from_depths.discard(depth)
            depth -= 1
        if t in {"WHERE", "SET", "LIMIT", "GROUP", "ORDER", "UNION", "HAVING", ";"}:
            from_depths.discard(depth)
        start = t in {"FROM", "JOIN", "STRAIGHT_JOIN"}
        if t == "FROM":
            from_depths.add(depth)
        elif t == "UPDATE" and verb == "UPDATE":
            start = True
            from_depths.add(depth)
        elif verb in {"INSERT", "REPLACE"} and t in {"INSERT", "REPLACE", "INTO"}:
            start = True
        elif verb in {"CREATE", "ALTER", "DROP", "TRUNCATE"} and t in {"TABLE", "TRUNCATE"}:
            start = True
        if not start and not (t == "," and depth in from_depths):
            continue
        j = i + 1
        while j < len(tokens) and tokens[j] in {
            "LOW_PRIORITY",
            "HIGH_PRIORITY",
            "DELAYED",
            "IGNORE",
            "INTO",
            "IF",
            "NOT",
            "EXISTS",
            "TABLE",
        }:
            j += 1
        while j + 2 < len(tokens) and tokens[j + 1] == ".":
            j += 2
        if j >= len(tokens) or not (_NAME.fullmatch(tokens[j]) or tokens[j].startswith("`")):
            continue
        name = _name(tokens[j])
        if name not in names:
            names.append(name)
        aliases[name] = name
        j += 1
        if j < len(tokens) and tokens[j] == "AS":
            j += 1
        if (
            j < len(tokens)
            and tokens[j] not in _END
            and (_NAME.fullmatch(tokens[j]) or tokens[j].startswith("`"))
        ):
            aliases[_name(tokens[j])] = name
    return names, aliases


def extract_tables(sql):
    return _tables(_tokens(sql or ""))[0]


def is_boilerplate(sql, boilerplate_tables=BOILERPLATE_TABLES):
    tokens = _tokens(sql or "")
    if not tokens or op_type(sql) == "META":
        return True
    tables = _tables(tokens)[0]
    if tables:
        return all(is_boilerplate_table(t, boilerplate_tables) for t in tables)
    return _verb(tokens) == "SELECT" and (
        len(tokens) < 2
        or tokens[1].startswith("@@")
        or tokens[1] in {"1", "VERSION", "DATABASE", "CONNECTION_ID", "LAST_INSERT_ID", "ROW_COUNT"}
    )


def classify_operation(sql, boilerplate_tables=BOILERPLATE_TABLES):
    op = op_type(sql)
    if op == "TX":
        return "TX"
    if is_boilerplate(sql, boilerplate_tables):
        return "BOILERPLATE"
    if op == "SELECT":
        return "READ"
    if op in WRITES:
        return "WRITE"
    return "BOILERPLATE"  # non-DML commands are outside the protected-effect model


def event_sql(event):
    if isinstance(event, str):
        return event
    return event.get("rendered_sql") or render_sql(event.get("sql") or "", event.get("bound_params"))


def extract_sql_literals(sql, bound_params=()):
    """Ordered concrete literals as strings, including prepared values."""
    params = list(bound_params or ())
    tokens = _tokens(sql or "")
    values = []
    index = 0
    for token in tokens:
        if token == "?" and index < len(params):
            value = params[index]
            index += 1
        else:
            value = _value(token)
        if value is not None:
            values.append(str(value))
    for value in params[index:]:
        if value is not None and str(value) not in values:
            values.append(str(value))
    return values


@dataclass(frozen=True)
class Binding:
    table: str
    column: str
    value: str
    clause: str


def extract_bindings(sql, bound_params=()):
    """Direct predicate, SET and INSERT bindings. Do not guess computed values."""
    ts = _tokens(render_sql(sql, bound_params))
    tables, aliases = _tables(ts)
    if not tables:
        return []
    found = []
    clause = ""
    columns = []
    for i, t in enumerate(ts):
        if t in {"WHERE", "ON", "HAVING", "SET"}:
            clause = t
        elif t in {"GROUP", "ORDER", "LIMIT", "UNION", ";"}:
            clause = ""
        elif t in {"VALUES", "VALUE"} and _verb(ts) in {"INSERT", "REPLACE"}:
            clause = "VALUES"
            if i and ts[i - 1] == ")":
                left = next((j for j in range(i - 2, -1, -1) if ts[j] == "("), None)
                if left is not None:
                    columns = [_name(c) for c in ts[left + 1 : i - 1 : 2]]
        if clause == "VALUES" and t == "(" and i and ts[i - 1] in {"VALUES", "VALUE", ","}:
            # Only consider simple, positional literal expressions.
            j, depth, start, idx = i + 1, 0, i + 1, 0
            while j < len(ts):
                if depth == 0 and ts[j] in {",", ")"}:
                    val = _value(ts[start]) if j == start + 1 else None
                    if val is not None and idx < len(columns):
                        found.append(Binding(tables[0], columns[idx], val, clause))
                    if ts[j] == ")":
                        break
                    idx += 1
                    start = j + 1
                depth += (ts[j] == "(") - (ts[j] == ")")
                j += 1
        if clause not in {"WHERE", "ON", "SET", "HAVING"} or i == 0 or i + 1 >= len(ts):
            continue
        if t not in {"=", "<=>", "!=", "<>", "<", "<=", ">", ">=", "LIKE", "IN", "BETWEEN"}:
            continue
        col = ts[i - 1]
        if not (_NAME.fullmatch(col) or col.startswith("`")):
            continue
        if i >= 3 and ts[i - 2] == ".":
            table = aliases.get(_name(ts[i - 3]))
        else:
            table = tables[0] if len(tables) == 1 else None
        if not table:
            continue
        j = i + 1
        if t == "IN" and ts[j] == "(":
            j += 1
            while j < len(ts) and ts[j] != ")":
                if _value(ts[j]) is not None:
                    found.append(Binding(table, _name(col), _value(ts[j]), clause))
                if ts[j + 1 : j + 2] != [","]:
                    break
                j += 2
        else:
            positions = [j]
            if t == "BETWEEN" and ts[j + 1 : j + 2] == ["AND"] and j + 2 < len(ts):
                positions.append(j + 2)
            for pos in positions:
                val = _value(ts[pos])
                if val is not None:
                    found.append(Binding(table, _name(col), val, clause))
    return found
