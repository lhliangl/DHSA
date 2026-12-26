#!/usr/bin/env python3
"""Transparent MySQL TCP/Unix proxy. Decode copies of cleartext packets only."""

import argparse
import asyncio
import itertools
import json
import os
import re
import signal
import socket
import struct
import sys
from datetime import datetime
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from dhsa.mysql_wire import (
    CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS,
    CLIENT_QUERY_ATTRIBUTES,
    Packet,
    Statement,
    decode_row,
    parse_column,
    parse_execute,
    parse_query,
)
from dhsa.sql_utils import extract_tables, op_type, render_sql

_SQL_IDS = itertools.count(1)
_TX_IDS = itertools.count(1)


def now_ms():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


class QueryLogger:
    """One event-loop thread writes each finished batch without interleaving."""

    def __init__(self, log_path, jsonl_path=None):
        self.log_path, self.jsonl_path = log_path, jsonl_path
        for path in (log_path, jsonl_path):
            if path:
                Path(path).parent.mkdir(parents=True, exist_ok=True)

    def write_events(self, events):
        if not events:
            return
        with open(self.log_path, "a", encoding="utf-8") as f:
            for event in events:
                sql = " ".join(event["rendered_sql"].split())
                f.write(f"[{event['timestamp']}] [conn_id={event['conn_id']}] {sql}\n")
        if self.jsonl_path:
            with open(self.jsonl_path, "a", encoding="utf-8") as f:
                for event in events:
                    f.write(json.dumps(event, ensure_ascii=False) + "\n")


_AUTOCOMMIT = re.compile(
    r"SET\s+(?:(?:@@)?(?:SESSION\.|LOCAL\.|SESSION\s+|LOCAL\s+)?"
    r"AUTOCOMMIT)\s*:?=\s*['\"]?(0|1|ON|OFF|TRUE|FALSE)\b"
)
_SAVEPOINT = re.compile(
    r"(SAVEPOINT|RELEASE SAVEPOINT|ROLLBACK(?: WORK)? TO(?: SAVEPOINT)?) "
    r"(`(?:``|[^`])+`|[\w$]+)"
)


class Transactions:
    """Apply boundaries only after their outcome is known."""

    def __init__(self):
        self.autocommit = True
        self.tx_id = None
        self.events = []
        self.savepoints = {}  # name -> first event *after* SAVEPOINT

    def flush(self, state):
        batch = self.events
        for event in batch:
            if event["tx_state"] is None:
                event["tx_state"] = state
        self.events = []
        self.tx_id = None
        self.savepoints.clear()
        return batch

    def accept(self, event):
        sql = re.sub(r"^(?:\s|/\*.*?\*/|(?:-- |#)[^\n]*\n)+", "", event["rendered_sql"], flags=re.S)
        sql = " ".join(sql.upper().rstrip(" ;").split())
        ok = event["outcome"] == "OK"
        begin = ok and re.match(r"^(?:BEGIN|START TRANSACTION)\b", sql)
        ddl = re.match(r"^(?:CREATE|ALTER|DROP|TRUNCATE)\b(?! TEMPORARY TABLE)", sql)
        setting = _AUTOCOMMIT.match(sql) if ok else None
        sp = _SAVEPOINT.match(sql) if ok else None
        ready = []
        if begin or (ddl and ok):
            ready = self.flush("COMMITTED")
        if setting:
            self.autocommit = setting[1] in {"1", "ON", "TRUE"}
        if self.tx_id is None and (
            begin
            or (
                not self.autocommit
                and (event["op_type"] in {"SELECT", "INSERT", "UPDATE", "DELETE"} or sp)
            )
        ):
            self.tx_id = next(_TX_IDS)

        end = None
        action = None
        if begin:
            action = "BEGIN"
        elif setting:
            action = "SET_AUTOCOMMIT"
            if self.autocommit:
                end = "COMMITTED"
        elif ddl and ok:
            action = "IMPLICIT_COMMIT"
        elif sp:
            name = sp[2].strip("`")
            if sp[1] == "SAVEPOINT":
                self.savepoints.pop(name, None)
                self.savepoints[name] = len(self.events) + 1
                action = "SAVEPOINT"
            elif sp[1].startswith("RELEASE"):
                self.savepoints.pop(name, None)
                action = "RELEASE_SAVEPOINT"
            else:
                action = "ROLLBACK_TO"
                if name in self.savepoints:
                    index = self.savepoints[name]
                    for prior in self.events[index:]:
                        prior["tx_state"] = "ROLLED_BACK_SAVEPOINT"
                    self.savepoints = {k: v for k, v in self.savepoints.items() if v <= index}
        elif ok and re.match(r"^COMMIT\b", sql):
            action, end = "COMMIT", "COMMITTED"
        elif ok and re.fullmatch(
            r"ROLLBACK(?: WORK)?(?: AND (?:NO )?CHAIN)?(?: (?:NO )?RELEASE)?", sql
        ):
            action, end = "ROLLBACK", "ROLLED_BACK"

        event.update(
            tx_id=self.tx_id,
            in_tx=self.tx_id is not None,
            autocommit=self.autocommit,
            tx_event=action,
            savepoint_depth=len(self.savepoints),
            tx_state=None,
        )
        if self.tx_id is None:
            event["tx_state"] = "AUTOCOMMIT"
            ready.append(event)
        else:
            self.events.append(event)
            if end:
                ready.extend(self.flush(end))
                if " AND CHAIN" in sql:
                    self.tx_id = next(_TX_IDS)
        return ready


class CaptureSession:
    """Per-connection protocol observer, also usable with offline packet fixtures."""

    def __init__(self, conn_id, max_rows=20):
        self.conn_id = conn_id
        self.max_rows = max_rows
        self.greeting = True
        self.flags = None
        self.opaque = False
        self.prepared_stmts = {}
        self.pending = None
        self.tx = Transactions()

    def client(self, data, seq=0):
        if self.flags is None:
            self.flags = Packet(data).uint(4)
            self.deprecate_eof = bool(self.flags & CLIENT_DEPRECATE_EOF)
            self.query_attributes = bool(self.flags & CLIENT_QUERY_ATTRIBUTES)
            self.client_found_rows = bool(self.flags & CLIENT_FOUND_ROWS)
            # TLS and compressed streams must pass through byte-for-byte.
            self.opaque = bool(self.flags & (0x800 | 0x20 | 0x04000000))
            return
        if seq or not data or self.opaque:
            return  # auth continuation or upload packet
        cmd = data[0]
        params, issue = [], None
        if cmd == 0x03:
            try:
                sql = parse_query(data, self.query_attributes)
            except ValueError as exc:
                sql, issue = "", str(exc)
            command = "COM_QUERY"
        elif cmd == 0x16:
            self.prepare_sql = Packet(data, 1).text()
            self.phase = "PREPARE"
            self.pending = {}
            return
        elif cmd in (0x17, 0x19):
            sid = Packet(data, 1).uint(4)
            if cmd == 0x19:
                self.prepared_stmts.pop(sid, None)
                return
            command = "COM_STMT_EXECUTE"
            stmt = self.prepared_stmts.get(sid)
            sql = stmt.sql if stmt else f"EXECUTE STMT #{sid}"
            if stmt:
                try:
                    params = parse_execute(data, stmt, self.query_attributes)
                except ValueError as exc:
                    issue = str(exc)
            else:
                issue = "unknown statement"
        else:
            return
        self.phase = "INIT"
        self.pending = dict(
            sql_id=next(_SQL_IDS),
            timestamp=now_ms(),
            conn_id=self.conn_id,
            cmd=command,
            sql=sql,
            rendered_sql=render_sql(sql, params) if params else sql,
            bound_params=params,
            client_found_rows=self.client_found_rows,
            op_type=op_type(sql),
            tables=extract_tables(sql),
            columns=[],
            result_rows=[],
            returned_rows=0,
            affected_rows=None,
            outcome=None,
            error_code=None,
            error_msg=None,
        )
        if issue:
            self.pending["capture_error"] = issue

    def finish(self, outcome):
        event, self.pending = self.pending, None
        event["outcome"] = outcome
        return self.tx.accept(event)

    def server(self, data):
        if self.greeting:
            self.greeting = False
            self.conn_id = Packet(data, data.index(b"\0", 1) + 1).uint(4)
            return []
        event = self.pending
        if event is None or not data:
            return []
        tag = data[0]
        p = Packet(data, 1)
        if self.phase == "PREPARE":
            self.pending = None
            if tag == 0:
                sid, cols, params = p.uint(4), p.uint(2), p.uint(2)
                self.prepared_stmts[sid] = Statement(self.prepare_sql, params, cols)
            return []  # prepare metadata is not execution evidence
        if tag == 0xFF:
            event["error_code"] = p.uint(2)
            if data[3:4] == b"#":
                p.take(6)
            event["error_msg"] = p.text()
            return self.finish("ERR")
        if self.phase == "INIT":
            if tag == 0:
                event["affected_rows"] = p.length()
                # OK info can distinguish matched rows from a real UPDATE delta.
                if event["op_type"] == "UPDATE":
                    changed = re.search(rb"Rows matched:\s*\d+\s+Changed:\s*(\d+)", data[p.pos :])
                    if changed:
                        event["changed_rows"] = int(changed[1])
                return self.finish("OK")
            if tag == 0xFB:
                return []  # wait for the final OK/ERR of LOCAL INFILE
            self.remaining = Packet(data).length()
            self.row_keys = set()
            self.phase = "COLUMNS"
        elif self.phase == "COLUMNS":
            try:
                column = parse_column(data)
                key = column["name"]
                if key in self.row_keys:
                    key = f"{column['table']}.{key}"
                if key in self.row_keys:
                    key += f"#{len(event['columns'])}"
                self.row_keys.add(key)
                column["row_key"] = key
                event["columns"].append(column)
            except ValueError as exc:
                event["row_capture_error"] = str(exc)
            self.remaining -= 1
            if not self.remaining:
                self.phase = "ROWS" if self.deprecate_eof else "COLUMN_EOF"
        elif self.phase == "COLUMN_EOF":
            self.phase = "ROWS"
        elif self.phase == "ROWS":
            if tag == 0xFE and len(data) < (0xFFFFFF if self.deprecate_eof else 9):
                return self.finish("RESULTSET")
            event["returned_rows"] += 1
            if event["returned_rows"] <= self.max_rows and not event.get("row_capture_error"):
                try:
                    row = decode_row(data, event["columns"], event["cmd"] == "COM_STMT_EXECUTE")
                    event["result_rows"].append(row)
                except ValueError as exc:
                    event["row_capture_error"] = str(exc)
        return []

    def disconnect(self):
        # A lost response must never be promoted to OK or a completed result set.
        batch = self.finish("UNKNOWN") if self.pending else []
        return batch + self.tx.flush("UNKNOWN_UNCOMMITTED")


_GT_PID_SENTINEL = Path("/home/lhl/dhsa/env/tmp/enable_gt_pid")


def _resolve_peer_pid(sock) -> int | None:
    """Opt-in ground-truth helper (active ONLY when _GT_PID_SENTINEL exists).

    Resolves the OS PID of a local client connecting to mysql_proxy via either
    Unix domain socket (SO_PEERCRED) or IPv4 loopback TCP (/proc/net/tcp +
    /proc/<pid>/fd scan restricted to php-fpm workers).
    """
    if sock is None or not _GT_PID_SENTINEL.exists():
        return None
    try:
        if sock.family == socket.AF_UNIX:
            creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid = struct.unpack("3i", creds)[0]
            return pid if pid > 0 else None
        if sock.family == socket.AF_INET:
            peer_ip, peer_port = sock.getpeername()
            if peer_ip != "127.0.0.1":
                return None
            hex_addr = f"0100007F:{peer_port:04X}"
            inode = None
            with open("/proc/net/tcp", "r", encoding="utf-8") as fh:
                next(fh, None)
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 10 and parts[1] == hex_addr and parts[3] == "01":
                        inode = parts[9]
                        break
            if not inode or inode == "0":
                return None
            target = f"socket:[{inode}]"
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                try:
                    comm = Path(f"/proc/{entry}/comm").read_text(encoding="utf-8", errors="ignore").strip()
                    if "php" not in comm:
                        continue
                    fd_dir = f"/proc/{entry}/fd"
                    for fd in os.listdir(fd_dir):
                        try:
                            if os.readlink(f"{fd_dir}/{fd}") == target:
                                return int(entry)
                        except OSError:
                            continue
                except OSError:
                    continue
    except Exception:
        return None
    return None


class MySQLProxyServer:
    def __init__(self, backend_host, backend_port, logger, max_rows=20):
        self.backend_host, self.backend_port = backend_host, backend_port
        self.logger = logger
        self.max_rows = max_rows
        self.connections = itertools.count(1)

    async def handle_client(self, client_reader, client_writer):
        session = CaptureSession(next(self.connections), self.max_rows)
        peer_pid = _resolve_peer_pid(client_writer.get_extra_info("socket"))

        def emit(events):
            if peer_pid is not None and events:
                for ev in events:
                    ev["_gt_peer_pid"] = peer_pid
            self.logger.write_events(events)

        try:
            server_reader, server_writer = await asyncio.open_connection(
                self.backend_host, self.backend_port
            )
        except OSError as exc:
            print(f"[mysql_proxy] backend connect failed: {exc}", file=sys.stderr)
            client_writer.close()
            return

        async def forward(reader, writer, upstream):
            buffer = bytearray()
            continuation = False
            try:
                while chunk := await reader.read(65536):
                    # Forward even partial frames immediately. TLS may begin in
                    # the same read as SSLRequest, or during the opposite read.
                    writer.write(chunk)
                    if not session.opaque:
                        buffer.extend(chunk)
                    pos = 0
                    while not session.opaque and len(buffer) - pos >= 4:
                        size = int.from_bytes(buffer[pos : pos + 3], "little")
                        end = pos + size + 4
                        if end > len(buffer):
                            break
                        seq = buffer[pos + 3]
                        data = bytes(buffer[pos + 4 : end])
                        pos = end
                        try:
                            if not continuation:
                                if upstream:
                                    session.client(data, seq)
                                else:
                                    emit(session.server(data))
                        except Exception as exc:
                            # Application traffic must survive a capture failure.
                            print(f"[mysql_proxy] capture: {exc}", file=sys.stderr)
                        continuation = size == 0xFFFFFF
                    del buffer[:pos]
                    await writer.drain()
            except ConnectionError:
                pass
            finally:
                writer.close()

        try:
            await asyncio.gather(
                forward(client_reader, server_writer, True),
                forward(server_reader, client_writer, False),
            )
        finally:
            server_writer.close()
            client_writer.close()
            emit(session.disconnect())


async def run_proxy(args):
    logger = QueryLogger(args.log, args.jsonl)
    proxy = MySQLProxyServer(args.backend_host, args.backend_port, logger, args.max_rows)

    servers = []
    tcp_server = await asyncio.start_server(proxy.handle_client, args.listen_host, args.listen_port)
    servers.append(tcp_server)
    print(
        f"[mysql_proxy] TCP listening on {args.listen_host}:{args.listen_port} -> {args.backend_host}:{args.backend_port}",
        flush=True,
    )

    if args.unix_socket:
        if os.path.exists(args.unix_socket):
            os.unlink(args.unix_socket)
        os.makedirs(os.path.dirname(os.path.abspath(args.unix_socket)), exist_ok=True)
        unix_server = await asyncio.start_unix_server(proxy.handle_client, path=args.unix_socket)
        os.chmod(args.unix_socket, 0o777)
        servers.append(unix_server)
        print(f"[mysql_proxy] Unix socket listening on {args.unix_socket}", flush=True)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    await stop_event.wait()
    for srv in servers:
        srv.close()
        await srv.wait_closed()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="DHSA MySQL Proxy")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=3306)
    parser.add_argument("--unix-socket", default="/home/lhl/dhsa/env/mysql_run/proxy.sock")
    parser.add_argument("--backend-host", default="127.0.0.1")
    parser.add_argument("--backend-port", type=int, default=3307)
    parser.add_argument("--log", default="/home/lhl/dhsa/env/logs/mysql_proxy.log")
    parser.add_argument("--jsonl", default="/home/lhl/dhsa/env/logs/mysql_proxy.jsonl")
    parser.add_argument("--max-rows", type=int, default=20)
    args = parser.parse_args()
    asyncio.run(run_proxy(args))


if __name__ == "__main__":
    main()
