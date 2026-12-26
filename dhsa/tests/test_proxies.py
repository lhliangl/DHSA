"""Wire fixtures, in-memory transports and temporary files only."""

import asyncio
import gzip
import io
import json
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, Mock, patch
from urllib.parse import urlsplit

from dhsa.mysql_wire import (
    CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS,
    CLIENT_QUERY_ATTRIBUTES,
    Statement,
    parse_execute,
    parse_query,
)
from dhsa.oracle import CONFIRMED, FrozenEvaluationCase, O5
from env.proxies.http_proxy import CaptureState, make_handler, request_fields, response_fields
from env.proxies.mysql_proxy import CaptureSession, MySQLProxyServer, QueryLogger

GREETING = b"\x0a8.0.0\x00" + struct.pack("<I", 314)
OK = b"\x00\x01\x00\x02\x00\x00\x00"
EOF = b"\xfe\x00\x00\x02\x00"
END = b"\xfe" + OK[1:]
ERR = b"\xff\x28\x04#42000invalid"
EXEC = struct.pack("<BIBI", 23, 7, 0, 1)


def length_string(s):
    if isinstance(s, str):
        s = s.encode()
    prefix = bytes([len(s)]) if len(s) < 251 else b"\xfc" + struct.pack("<H", len(s))
    return prefix + s


def column(name, kind=253, flags=0, charset=45):
    meta = ["def", "shop", "items", "items", name, name]
    return b"".join(map(length_string, meta)) + struct.pack(
        "<BHIBHBxx", 12, charset, 32, kind, flags, 0
    )


def session(flags=0, **kw):
    s = CaptureSession(1, **kw)
    s.server(GREETING)
    s.client(struct.pack("<I", flags), 1)
    s.server(OK)
    return s


def query(s, text, reply=OK):
    s.client(b"\x03" + text.encode())
    return s.server(reply)


def prepare(s, sql, params=1, columns=1):
    s.client(b"\x16" + sql.encode())
    s.server(struct.pack("<BIHHBH", 0, 7, columns, params, 0, 0))
    s.server(column("ignored"))


class WireTests(unittest.TestCase):
    def test_text_rows_null_binary_limits_and_eof(self):
        s = session(CLIENT_FOUND_ROWS)
        s.client(b"\x03SELECT id,title,opt,bin,broken FROM items")
        for packet in [
            b"\x05",
            column("id", 3),
            column("title"),
            column("opt"),
            column("bin", 252, charset=63),
            column("broken"),
            EOF,
        ]:
            self.assertEqual(s.server(packet), [])
        for i in range(23):
            row = (
                length_string(str(i))
                + length_string("图" * 260)
                + b"\xfb"
                + length_string("opaque")
                + length_string(b"\xff")
            )
            s.server(row)
        (event,) = s.server(EOF)
        self.assertEqual(event["conn_id"], 314)
        self.assertTrue(event["client_found_rows"])
        self.assertEqual(event["returned_rows"], 23)
        self.assertEqual(len(event["result_rows"]), 20)
        self.assertEqual(event["result_rows"][0], dict(id="0", title="图" * 256, opt=None))
        self.assertEqual(event["columns"][1]["table"], "items")
        self.assertEqual(event["columns"][1]["name"], "title")
        self.assertEqual(event["tables"], ["items"])
        self.assertEqual(event["op_type"], "SELECT")
        self.assertEqual(event["tx_state"], "AUTOCOMMIT")

    def test_prepare_execute_reuse_and_close(self):
        s = session(CLIENT_DEPRECATE_EOF)
        prepare(s, "SELECT id,title,opt FROM items WHERE id=? AND name=?", 2, 3)
        stmt = s.prepared_stmts[7]
        self.assertEqual((stmt.num_params, stmt.num_cols), (2, 3))
        s.client(EXEC + b"\x00\x01\x03\x00\xfd\x00" + struct.pack("<i", 42) + length_string("O'Brien"))
        for packet in [
            b"\x03",
            column("id", 3, 32),
            column("title"),
            column("opt"),
            b"\x00\x10" + struct.pack("<I", 4294967295) + length_string("Rare Book"),
        ]:
            s.server(packet)
        (event,) = s.server(END)
        self.assertEqual(event["result_rows"], [dict(id="4294967295", title="Rare Book", opt=None)])
        self.assertEqual(event["bound_params"], [42, "O'Brien"])
        self.assertTrue(event["rendered_sql"].endswith("id=42 AND name='O''Brien'"))
        s.client(EXEC + b"\x02\x00" + struct.pack("<i", -8))
        (another,) = s.server(OK)
        self.assertEqual(another["bound_params"], [-8, None])
        self.assertEqual(another["sql"], event["sql"])
        self.assertFalse(another["client_found_rows"])
        s.client(b"\x19" + struct.pack("<I", 7))
        self.assertFalse(s.prepared_stmts)
        h = dict(response_text_preview="Rare Book", status_code=200)
        self.assertEqual(O5(FrozenEvaluationCase(h, [event], h, [event])).verdict, CONFIRMED)

    def test_unsigned_float_decimal_and_temporal(self):
        kinds = [1, 2, 3, 8, 4, 5, 253, 254, 252, 246, 10, 12]
        types = b"".join(bytes((k, 128 if k == 8 else 0)) for k in kinds)
        params = (
            struct.pack("<bhiQfd", -4, -56, 67, 2**64 - 1, 1.5, 2.25)
            + b"".join(map(length_string, ["abc", "xyz", b"data", "18.20"]))
            + struct.pack("<BHBB", 4, 2025, 1, 9)
            + struct.pack("<BHBBBBBI", 11, 2024, 12, 21, 9, 5, 4, 123)
        )
        stmt = Statement("...", len(kinds), 0)
        self.assertEqual(
            parse_execute(EXEC + b"\0\0\x01" + types + params, stmt),
            [
                -4,
                -56,
                67,
                2**64 - 1,
                1.5,
                2.25,
                "abc",
                "xyz",
                "data",
                "18.20",
                "2025-01-09",
                "2024-12-21 09:05:04.000123",
            ],
        )

    def test_attributes(self):
        s = session(CLIENT_QUERY_ATTRIBUTES | CLIENT_DEPRECATE_EOF)
        (event,) = query(s, "\x00\x01UPDATE items SET a=2")
        self.assertEqual(event["sql"], "UPDATE items SET a=2")
        data = b"\x03\x01\x01\x00\x01\xfd\x00\x01a\x03fooSELECT 1"
        self.assertEqual(parse_query(data, True), "SELECT 1")
        prepare(s, "UPDATE items SET a=?")
        s.client(EXEC + b"\x02\x00\x01\x01\x00\x00\xfd\x00\x01a\x08\x03foo")
        (event,) = s.server(OK)
        self.assertEqual(event["bound_params"], [8])

    def test_unknown_parameters_rows_and_errors(self):
        s = session(CLIENT_DEPRECATE_EOF)
        prepare(s, "SELECT title FROM items WHERE key1=?")
        s.client(EXEC + b"\x00\x01\xf1\x00\x12")
        s.server(b"\x01")
        s.server(column("test", 241))
        s.server(b"\x00\x00\x01")
        (e,) = s.server(END)
        self.assertIn("capture_error", e)
        self.assertIn("row_capture_error", e)
        self.assertEqual(e["returned_rows"], 1)
        self.assertEqual(e["result_rows"], [])
        (failed,) = query(s, "SELECT broken", ERR)
        self.assertEqual((failed["error_code"], failed["error_msg"]), (1064, "invalid"))
        s.client(b"\x03SELECT title FROM items")
        (incomplete,) = s.disconnect()
        self.assertEqual(incomplete["outcome"], "UNKNOWN")

    def test_legacy_and_json_logs(self):
        s = session(CLIENT_FOUND_ROWS)
        prepare(s, "UPDATE items SET a=?")
        s.client(EXEC + b"\x00\x01\x01\x00\x09")
        batch = s.server(OK + b"Rows matched: 1  Changed: 0  Warnings: 0")
        self.assertEqual(batch[0]["changed_rows"], 0)
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / "old.log"
            rich = Path(tmp) / "new.jsonl"
            logger = QueryLogger(log, rich)
            logger.write_events(batch)
            self.assertIn("[conn_id=314] UPDATE items SET a=9\n", log.read_text())
            self.assertEqual(json.loads(rich.read_text()), batch[0])


class TransactionTests(unittest.TestCase):
    def test_savepoints(self):
        s = session()
        commands = [
            "START TRANSACTION",
            "UPDATE docs SET x=1",
            "SAVEPOINT first",
            "UPDATE docs SET x=2",
            "SAVEPOINT second",
            "UPDATE docs SET x=3",
            "ROLLBACK TO SAVEPOINT first",
            "UPDATE docs SET x=4",
            "RELEASE SAVEPOINT first",
        ]
        for statement in commands:
            self.assertEqual(query(s, statement), [])
        batch = query(s, "COMMIT")
        self.assertEqual(
            [e["tx_state"] for e in batch],
            ["COMMITTED"] * 3 + ["ROLLED_BACK_SAVEPOINT"] * 3 + ["COMMITTED"] * 4,
        )
        self.assertEqual([e["savepoint_depth"] for e in batch], [0, 0, 1, 1, 2, 2, 1, 1, 0, 0])
        self.assertEqual(len({e["tx_id"] for e in batch}), 1)
        self.assertTrue(all(e["in_tx"] for e in batch))
        self.assertEqual(query(s, "UPDATE docs SET x=5")[0]["tx_state"], "AUTOCOMMIT")

    def test_rollback_and_reuse(self):
        s = session()
        for text in [
            "BEGIN",
            "SAVEPOINT a",
            "DELETE FROM docs",
            "ROLLBACK TO a",
            "UPDATE docs SET a=1",
        ]:
            query(s, text)
        batch = query(s, "ROLLBACK")
        self.assertEqual(batch[2]["tx_state"], "ROLLED_BACK_SAVEPOINT")
        self.assertEqual(batch[-2]["tx_state"], "ROLLED_BACK")
        query(s, "BEGIN")
        self.assertGreater(query(s, "COMMIT")[0]["tx_id"], batch[0]["tx_id"])

    def test_autocommit_ddl_and_disconnect(self):
        s = session()
        query(s, "SET @@session.autocommit=0")
        self.assertFalse(s.tx.autocommit)
        self.assertEqual(query(s, "UPDATE t SET i=1"), [])
        first = query(s, "ALTER TABLE t ADD j int")
        self.assertEqual([e["tx_state"] for e in first], ["COMMITTED", "AUTOCOMMIT"])
        self.assertEqual(query(s, "DELETE FROM t"), [])
        second = query(s, "SET autocommit=1")
        self.assertTrue(s.tx.autocommit)
        self.assertGreater(second[0]["tx_id"], first[0]["tx_id"])
        self.assertEqual(second[0]["tx_state"], "COMMITTED")
        query(s, "BEGIN")
        query(s, "SAVEPOINT sp")
        query(s, "UPDATE t SET i=0")
        query(s, "ROLLBACK TO sp")
        query(s, "UPDATE t SET i=1")
        self.assertFalse(query(s, "COMMIT", ERR))
        final = s.disconnect()
        self.assertEqual(final[2]["tx_state"], "ROLLED_BACK_SAVEPOINT")
        self.assertEqual(final[4]["tx_state"], "UNKNOWN_UNCOMMITTED")
        self.assertEqual(final[-1]["outcome"], "ERR")


class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def test_tls_transition_and_unmodified_streams(self):
        def frame(payload, seq):
            return len(payload).to_bytes(3, "little") + bytes([seq]) + payload

        client_reader, server_reader = asyncio.StreamReader(), asyncio.StreamReader()
        client, server = Mock(), Mock()
        client.drain, server.drain = AsyncMock(), AsyncMock()
        greeting = frame(GREETING, 0)
        hello = frame(struct.pack("<I", 0x800) + bytes(28), 1) + b"\x16\x03\x01\0\x04abc"
        response = b"\x16\x03\x01\x00\x04xyz"
        logger = Mock()
        proxy = MySQLProxyServer("unused", 1, logger)
        with patch("asyncio.open_connection", new=AsyncMock(return_value=(server_reader, server))):
            task = asyncio.create_task(proxy.handle_client(client_reader, client))
            server_reader.feed_data(greeting[:2])
            await asyncio.sleep(0)
            server_reader.feed_data(greeting[2:])
            await asyncio.sleep(0)
            client_reader.feed_data(hello)
            await asyncio.sleep(0)
            server_reader.feed_data(response)
            server_reader.feed_eof()
            client_reader.feed_eof()
            await asyncio.wait_for(task, 1)
        self.assertEqual(b"".join(c.args[0] for c in client.write.call_args_list), greeting + response)
        self.assertEqual(b"".join(c.args[0] for c in server.write.call_args_list), hello)
        self.assertFalse(any(call.args[0] for call in logger.write_events.call_args_list))


class HTTPTests(unittest.TestCase):
    def test_channels(self):
        url = urlsplit("/books/A%20B?ref=1&lang=en&lang=de")
        obj = request_fields(url, "application/json; charset=utf-8", b'{"ref":2,"x":true}')
        self.assertEqual(obj["json_params"], {"ref": 2, "x": True})
        self.assertEqual(obj["query_params"], {"ref": "1", "lang": ["en", "de"]})
        self.assertEqual(obj["form_params"], {})
        self.assertEqual(obj["path_segments"], ["books", "A B"])
        obj = request_fields(url, "application/x-www-form-urlencoded", b"ref=3&k=")
        self.assertEqual(obj["post_body_raw"], "ref=3&k=")
        self.assertEqual(obj["form_params"], {"ref": "3", "k": ""})
        self.assertEqual(obj["params"]["ref"], "3")
        self.assertEqual(obj["query_params"]["ref"], "1")
        self.assertIsNone(request_fields(url, "application/json", b"{")["json_params"])

    def test_binary_redirect_and_decompression(self):
        for mime in ("image/jpeg", "application/pdf"):
            obj = response_fields(200, [("Content-Type", mime)], b"raw")
            self.assertTrue(obj["is_binary"])
            self.assertIsNone(obj["response_text_preview"])
        headers = [("location", "/login"), ("content-type", "text/html"), ("Content-Encoding", "gzip")]
        obj = response_fields(302, headers, gzip.compress(b"A" * 70000))
        self.assertEqual(obj["response_text_preview"], "A" * 65536)
        self.assertEqual(obj["location"], "/login")
        self.assertTrue(obj["preview_truncated"])
        self.assertFalse(obj["is_binary"])

    def test_files_and_log_rotation(self):
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / "events.jsonl"
            state = CaptureState(tmp, log)
            state.save_pair(state.next_id(), b"req", b"resp", {"req_id": 1})
            log.rename(Path(tmp) / "previous")
            state = CaptureState(tmp, log)
            self.assertEqual(state.next_id(), 2)
            state.save_pair(2, b"req2", b"resp2", {"req_id": 2})
            obj = json.loads(log.read_text())
            self.assertEqual(Path(obj["response_body_file"]).read_bytes(), b"resp2")
            self.assertEqual((Path(tmp) / "00001-request").read_bytes(), b"req")

    def test_handler_offline(self):
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / "log.jsonl"
            handler = make_handler(CaptureState(tmp, log))
            h = handler.__new__(handler)
            h.path = "http://example.test/books/2?code=1"
            h.headers = {"Content-Length": "3", "Content-Type": "application/x-www-form-urlencoded"}
            h.command, h.rfile, h.wfile = "POST", io.BytesIO(b"x=4"), io.BytesIO()
            h.send_response, h.send_header, h.end_headers = Mock(), Mock(), Mock()
            with patch("http.client.HTTPConnection") as conn:
                response = conn.return_value.getresponse.return_value
                response.status, response.reason = 200, "OK"
                response.read.return_value = b"hi"
                response.getheaders.return_value = [("Content-Type", "text/plain")]
                h.do_POST()
            event = json.loads(log.read_text())
            self.assertEqual(event["form_params"], {"x": "4"})
            self.assertEqual(event["response_text_preview"], "hi")
            self.assertEqual(h.wfile.getvalue(), b"hi")
            self.assertTrue(Path(event["response_body_file"]).read_bytes().endswith(b"\r\n\r\nhi"))


if __name__ == "__main__":
    unittest.main()
