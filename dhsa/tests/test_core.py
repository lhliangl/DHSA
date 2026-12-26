"""Offline fixtures for individual ablations and their shared capture schema."""

import html
import io
import json
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import quote, quote_plus

from dhsa.__main__ import main
from dhsa.baselines.feedback import feedback as Feedback
from dhsa.baselines.resp_sim import resp_sim as O1
from dhsa.baselines.sql_text import sql_text as O3
from dhsa.matcher import evaluate_matching, match_events
from dhsa.oracle import (
    ABSENT,
    CONFIRMED,
    INCONCLUSIVE,
    O2,
    O4,
    O5,
    FrozenEvaluationCase,
    _aggregate_summary_select,
    _cache_write,
    _container_scoped_read,
    _public_surface_key,
    compute_metrics,
)
from dhsa.oracles import ORACLES
from dhsa.pipeline import _finding_key
from dhsa.replay import FixtureSession
from dhsa.resource_inference import infer_rbp, infer_ubp, infer_ubp_legacy_hardcoded
from dhsa.sql_utils import (
    classify_operation,
    extract_bindings,
    extract_sql_literals,
    extract_tables,
    is_audit_table,
    is_boilerplate,
    is_boilerplate_table,
    normalize_sql_template,
    op_type,
    render_sql,
)
from dhsa.url_dedup import ExactUrlDeduplicator, benchmark_dedup, normalize_url


class SQLTests(unittest.TestCase):
    def test_normalization(self):
        pairs = [
            (
                "select * FROM `orders` WHERE x IN (4, 5) AND id = -2;",
                "SELECT * from orders WHERE x in (?) and id=?",
            ),
            ("UPDATE x SET a='me',b=10.50 WHERE id=4", "update x set a=?,b=? where id = ?"),
            ("insert into t(x,y) VALUES (1,'foo'),(2,'bar')", "INSERT INTO t (x, y) values (?,?)"),
            ("DELETE FROM x WHERE id=1 /* z */", "delete from x where id=?"),
            ("SELECT 'a\\'b', 1.2e+4 FROM t", "SELECT ?,? FROM t"),
        ]
        for left, right in pairs:
            with self.subTest(left=left):
                self.assertEqual(normalize_sql_template(left), normalize_sql_template(right))
        self.assertNotEqual(
            normalize_sql_template("UPDATE x SET a=?"), normalize_sql_template("UPDATE x SET b=?")
        )

    def test_fallback(self):
        with patch("sqlparse.lexer.tokenize", side_effect=ValueError):
            self.assertEqual(
                normalize_sql_template("select cost from bills where price=2.3"),
                "SELECT COST FROM BILLS WHERE PRICE = ?",
            )

    def test_filters(self):
        self.assertEqual(
            extract_tables("SELECT * FROM `db`.`Users` u JOIN bills b ON u.i=b.i"), ["users", "bills"]
        )
        self.assertEqual(extract_tables("INSERT IGNORE INTO app.docs(a) VALUES (3)"), ["docs"])
        self.assertEqual(extract_tables("DELETE FROM a WHERE k IN (SELECT id FROM b)"), ["a", "b"])
        for table in (
            "sessions",
            "audit_logs",
            "activity_log",
            "action_logs",
            "sys_oper_log",
            "sys_logininfor",
            "logs",
            "syslog",
            "phpns_syslog",
            "app_audit_syslog",
        ):
            self.assertTrue(is_boilerplate(f"INSERT INTO {table} VALUES (1)"))
        self.assertTrue(is_audit_table("phpns_syslog"))
        self.assertTrue(is_boilerplate_table("phpns_syslog"))
        self.assertFalse(is_boilerplate_table("phpns_syslog", set()))
        self.assertFalse(is_boilerplate("INSERT INTO phpns_syslog VALUES (1)", set()))
        self.assertFalse(is_boilerplate("SELECT * FROM logs", set()))
        self.assertTrue(is_boilerplate("SELECT * FROM custom", {"custom"}))
        self.assertFalse(is_boilerplate("SELECT * FROM blogs"))
        self.assertFalse(is_boilerplate("SELECT * FROM docs JOIN sessions ON docs.x=sessions.x"))
        for sql in ["SHOW tables", "SET NAMES utf8mb4", "SELECT @@version", "select 1"]:
            self.assertEqual(classify_operation(sql), "BOILERPLATE")
        self.assertEqual(classify_operation("BEGIN"), "TX")
        self.assertEqual(classify_operation("SET autocommit=0"), "TX")
        self.assertEqual(classify_operation("SELECT * FROM docs"), "READ")
        self.assertEqual(classify_operation("DELETE FROM docs"), "WRITE")
        self.assertEqual(op_type("/* user */ SHOW TABLES"), "META")
        self.assertEqual(op_type("ALTER TABLE t ADD c INT"), "OTHER")

    def test_values_and_placeholders(self):
        stmt = "UPDATE t SET name=?, `?`='why?', price=4.50 /* ? */ WHERE id=?"
        self.assertEqual(
            render_sql(stmt, ["O'Brien", 34]),
            "UPDATE t SET name='O''Brien', `?`='why?', price=4.50 /* ? */ WHERE id=34",
        )
        self.assertEqual(extract_sql_literals(stmt, ["O'Brien", 34]), ["O'Brien", "why?", "4.50", "34"])
        self.assertEqual(
            extract_sql_literals("SELECT col FROM x WHERE a IN (?, ?, ?)", [1, None, 3]), ["1", "3"]
        )
        self.assertEqual(
            render_sql("select '?', ? -- ?\n, ?", ["a?", None]), "select '?', 'a?' -- ?\n, NULL"
        )

    def test_bindings(self):
        s = "SELECT * FROM docs d JOIN users u ON u.f=d.f WHERE d.ref IN (2,3) AND u.uid=?"
        self.assertEqual(
            [(b.table, b.column, b.value) for b in extract_bindings(s, [8])],
            [("docs", "ref", "2"), ("docs", "ref", "3"), ("users", "uid", "8")],
        )
        self.assertEqual(
            [
                (b.column, b.value)
                for b in extract_bindings("INSERT INTO t (doc, price) VALUES ('A',?),('B',?)", [1, 2])
            ],
            [("doc", "A"), ("price", "1"), ("doc", "B"), ("price", "2")],
        )
        self.assertEqual(extract_bindings("select 'abc' from docs limit 9"), [])


class DedupTests(unittest.TestCase):
    def test_routes(self):
        uid = "fa123456-e88b-46d3-b345-426614174000"
        url = f"https://EXAMPLE.test/v1/32/{uid}/012abcde1234?a=43&do=1&mode=2&controller=5&action=4"
        self.assertEqual(
            normalize_url(url),
            "https://example.test/v1/p1/p1/p1?a=p1&action=4&controller=5&do=1&mode=2",
        )
        self.assertEqual(normalize_url("/x?v=7&v=2", special_para={"v"}), "/x?v=7&v=2")
        self.assertNotEqual(normalize_url("/v1/x"), normalize_url("/v2/x"))

    def test_membership(self):
        d = ExactUrlDeduplicator()
        self.assertTrue(d.add("/doc/1?action=view"))
        self.assertFalse(d.add("/doc/2?action=view"))
        self.assertTrue(d.add("/doc/2?action=edit"))

    def test_benchmark_dedup(self):
        urls = ["/a/1", "/a/2", "/a/1", "/b/3", "/c/4"]
        counts = benchmark_dedup(urls)
        self.assertEqual(counts["total"], 5)
        self.assertEqual(counts["distinct_keys"], 3)
        self.assertEqual(counts["exact_duplicates"], 1)
        self.assertEqual(counts["structural_collisions"], 1)
        self.assertEqual(counts["exact_collisions"], 2)


class AttributionTests(unittest.TestCase):
    def test_competing_bursts_and_repeated_queries(self):
        reqs = [
            dict(req_id="a", method="GET", url="/docs/12", request_start=0, request_end=100),
            dict(req_id="b", method="GET", query_params={"k": 98}, request_start=15, request_end=120),
        ]
        sql = [
            dict(sql_id=1, timestamp=37, conn_id=10, sql="SELECT category FROM groups"),
            dict(sql_id=2, timestamp=39, conn_id=11, sql="SELECT category FROM groups"),
            dict(
                sql_id=3,
                timestamp=45,
                conn_id=11,
                sql="SELECT * FROM docs WHERE id=?",
                bound_params=[98],
            ),
            dict(sql_id=4, timestamp=63, conn_id=10, sql="SELECT * FROM docs WHERE id=12"),
            dict(
                sql_id=5,
                timestamp=69,
                conn_id=10,
                sql="SELECT category FROM groups",
                tx_state="ROLLED_BACK_SAVEPOINT",
            ),
            dict(sql_id=6, timestamp=321, conn_id=10, sql="COMMIT"),
        ]
        result = match_events(reqs, [sql[1], sql[2], sql[0], *sql[3:]])
        truth = [("a", 1), ("b", 2), ("b", 3), ("a", 4), ("a", 5)]
        self.assertEqual(result.pairs, truth)
        self.assertEqual(result.unattributed, [6])
        self.assertEqual(result.traces[0]["sql_events"], [sql[0], sql[3], sql[4]])
        self.assertEqual(evaluate_matching(result, truth)["F1_match"], 1)

    def test_tie_and_window_boundaries(self):
        reqs = [
            dict(req_id=1, request_start=200, request_end=300),
            dict(req_id=2, request_start=250, request_end=350),
        ]
        events = [dict(timestamp=t, sql="SELECT title FROM docs") for t in [149, 150, 290, 550, 551]]
        result = match_events(reqs, events)
        self.assertEqual(result.pairs, [(1, 1), (2, 2), (2, 3)])
        self.assertEqual(result.ambiguous, [2])
        self.assertEqual(result.unattributed, [0, 4])
        self.assertEqual(evaluate_matching(result, result.pairs)["ambiguous_rate"], 0.2)

    def test_method_and_parameter_channels(self):
        reqs = [
            dict(
                req_id=i,
                method=m,
                request_start=0,
                request_end=80,
                json_params={"ref": {"value": 123}} if i else {},
                form_params={"doc": 12} if not i else {},
            )
            for i, m in enumerate(("GET", "POST"))
        ]
        events = [
            dict(timestamp=20, sql=s)
            for s in (
                "INSERT INTO docs (title) VALUES ('abc')",
                "SELECT * FROM docs",
                "UPDATE docs SET title='abc' WHERE ref=12",
                "SELECT * FROM docs WHERE ref=123",
            )
        ]
        self.assertEqual(match_events(reqs, events).pairs, [(1, 0), (0, 1), (0, 2), (1, 3)])

    def test_metrics_include_misses(self):
        m = evaluate_matching([(1, 1), (1, 2), (2, 3)], [(1, 1), (2, 2), (2, 3), (3, 4)])
        self.assertAlmostEqual(m["Precision_match"], 2 / 3)
        self.assertEqual(m["Recall_match"], 0.5)
        self.assertAlmostEqual(m["F1_match"], 4 / 7)
        self.assertEqual(m["request_exact_match_accuracy"], 0)

    def test_pool_reuse_and_iso_time(self):
        def stamp(ms):
            return f"2026-12-11 08:00:00.{ms:03}"

        requests = [
            dict(req_id=i, request_start=stamp(start), request_end=stamp(end))
            for i, start, end in [(1, 20, 55), (2, 60, 100)]
        ]
        sql = [
            dict(timestamp=stamp(ms), conn_id=7, sql="SELECT * FROM items") for ms in (30, 35, 45, 75)
        ]
        self.assertEqual(match_events(requests, sql).pairs, [(1, 0), (1, 1), (1, 2), (2, 3)])


class ResourceTests(unittest.TestCase):
    def test_role_filter(self):
        a = [
            dict(url="/docs/7", sqls=["SELECT * FROM docs"]),
            dict(url="/admin", sqls=["SET NAMES utf8"]),
            dict(method="POST", url="/settings", sqls=["UPDATE config SET v=1"]),
        ]
        b = [dict(url="/docs/8", sqls=[])]
        out = infer_rbp({"a": a, "b": b}, filter_zero_sql=True)
        self.assertEqual(out["exclusive"], {"a": [("POST", "/settings")], "b": []})
        self.assertEqual(out["filtered_out"]["a"], [("GET", "/admin")])
        self.assertIn(("GET", "/admin"), infer_rbp({"a": a})["exclusive"]["a"])

    @staticmethod
    def trace(n):
        return [
            dict(
                method="POST",
                url=f"/things/{n}?ref={n}",
                form_params={"ref": str(n)},
                json_params={"doc": {"code": f"slug-{n}"}},
                sql_events=[
                    dict(
                        sql="UPDATE items SET slug=? WHERE foreign_key=?", bound_params=[f"slug-{n}", n]
                    ),
                    dict(sql=f"INSERT INTO audit_logs (entity) VALUES ({n})"),
                ],
            )
        ]

    def test_associations(self):
        left, right = self.trace(15), self.trace(22)
        findings = infer_ubp(left, right)
        self.assertEqual(
            {(f["channel"], f["param_key"], f["sql_column"]) for f in findings},
            {
                ("path", "1", "foreign_key"),
                ("form", "ref", "foreign_key"),
                ("query", "ref", "foreign_key"),
                ("json", "doc.code", "slug"),
            },
        )
        self.assertEqual(
            {f["channel"] for f in findings if f["multi_channel_ambiguity"]}, {"query", "form"}
        )
        self.assertEqual(infer_ubp(left, left), [])
        right[0]["sql_events"][0]["bound_params"] = ["else", 99]
        self.assertEqual(infer_ubp(left, right), [])

    def test_legacy(self):
        trace = [
            dict(sqls=["SELECT * FROM x WHERE t.User_ID = 8"]),
            dict(sqls=["SELECT userid FROM y WHERE id=2"]),
        ]
        self.assertEqual(infer_ubp_legacy_hardcoded(trace), trace[:1])

    def test_bound_slug(self):
        def row(slug):
            return dict(
                url=f"/docs/{slug}",
                sql_events=[dict(sql="SELECT title FROM docs WHERE alias=?", bound_params=[slug])],
            )

        (result,) = infer_ubp([row("river-valley")], [row("blue-hill")])
        self.assertEqual(result["endpoint"], ("GET", "/docs/p1"))
        self.assertEqual(result["sql_column"], "alias")

    def test_offline_session(self):
        fixture = {"query": {"ref": 1}, "form": {"ref": 1, "_token": "old"}}
        session = FixtureSession()
        a = session.replay(fixture, method="POST", synchronized={"ref": 3})
        b = session.replay(fixture, method="POST", per_channel={"form": {"ref": 3}})
        self.assertEqual(a["query"]["ref"], a["form"]["ref"])
        self.assertNotEqual(b["query"]["ref"], b["form"]["ref"])
        self.assertNotEqual(a["form"]["_token"], b["form"]["_token"])
        self.assertEqual(fixture["form"], {"ref": 1, "_token": "old"})


def http(body="private-record", status=200, **kwargs):
    return dict(response_text_preview=body, status_code=status, **kwargs)


def read(value="private-record", **kwargs):
    return dict(
        dict(
            sql="SELECT title FROM docs WHERE id=42",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[{"title": value}],
        ),
        **kwargs,
    )


def write(**kwargs):
    return dict(
        dict(
            sql="UPDATE docs SET title='new' WHERE id=42",
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        ),
        **kwargs,
    )


def case(legit, attack, owner=None, response=None, **kwargs):
    return FrozenEvaluationCase(owner or http(), [legit], response or http(), attack, **kwargs)


class OracleTests(unittest.TestCase):
    def test_frozen_pair(self):
        event = read()
        c = case(event, [event])
        event["result_rows"][0]["title"] = "replaced"
        with self.assertRaises(TypeError):
            c.attack_http["status_code"] = 404
        self.assertEqual(c.attack_sql_events[0]["result_rows"][0]["title"], "private-record")
        for name, fn in ORACLES.items():
            with self.subTest(variant=name):
                self.assertEqual(fn(c).verdict, CONFIRMED)

    def test_v1_similarity(self):
        c = case(read(), [], http('{"x":1, "y":2}'), http('{"y":2,"x":1}', 201))
        self.assertEqual(O1(c).verdict, CONFIRMED)
        self.assertEqual(O1(replace(c, attack_http=http("denied", 403))).verdict, ABSENT)
        c = case(read(), [], http("hello"), http("hallo"))
        self.assertEqual(O1(c).verdict, CONFIRMED)
        self.assertEqual(O1(c, 0.95).verdict, ABSENT)

    def test_original_whitespace_and_template_differences(self):
        c = case(read(), [read(sql="SELECT   title FROM docs WHERE id=42"), read()])
        self.assertEqual(O3(c).verdict, CONFIRMED)
        c = case(read(), [read(sql="SELECT title FROM docs WHERE id=43", outcome="ERR")])
        self.assertEqual(O2(c).verdict, CONFIRMED)
        self.assertEqual(O3(c).verdict, CONFIRMED)
        self.assertEqual(O5(c).verdict, ABSENT)
        c_diff = case(read(), [read(sql="SELECT title FROM other_docs WHERE id=42")])
        self.assertEqual(O3(c_diff).verdict, ABSENT)
        self.assertEqual(
            O2(case(read(), [read(), write(sql="INSERT INTO logs VALUES (5)")])).verdict, CONFIRMED
        )

    def test_horizontal_rules(self):
        e = read(sql="SELECT title FROM docs d WHERE d.`id` = ?", bound_params=[42])
        c = case(read(), [e], attack_type="HPEV", target_params={"id": 42})
        for fn in O2, O3, O5:
            self.assertEqual(fn(c).verdict, CONFIRMED)
        self.assertEqual(O3(replace(c, attack_http=http(status=201))).verdict, ABSENT)
        other = replace(c, attack_sql_events=[read(sql="SELECT title FROM docs WHERE id=420")])
        for fn in O2, O3, O5:
            self.assertEqual(fn(other).verdict, ABSENT)
        update = case(
            write(),
            [write(sql="UPDATE docs SET id=42 WHERE id=1")],
            attack_type="HPEV",
            target_params={"id": 42},
        )
        self.assertEqual(O3(update).verdict, ABSENT)
        self.assertEqual(O5(update).verdict, ABSENT)

    def test_denials_and_soft_denial(self):
        for response in [
            http("Forbidden", 403),
            http("Auth", 401),
            http("", 302, location="/auth/login?next=index"),
            http("Sorry", 200),
        ]:
            c = case(read(), [read()], response=response)
            self.assertEqual(O5(c).verdict, ABSENT)
            self.assertEqual(O2(c).verdict, CONFIRMED)
        self.assertEqual(O4(c).verdict, CONFIRMED)
        self.assertEqual(O3(c).verdict, CONFIRMED)
        self.assertEqual(O5(c).reason, "missing_expected_witness")

    def test_empty_or_failed_reads(self):
        for event in [read(returned_rows=0), read(outcome="ERR")]:
            self.assertEqual(O5(case(read(), [event])).verdict, ABSENT)

    def test_encodings(self):
        value = 'résumé & <"title">'
        for form in [
            value,
            html.escape(value),
            json.dumps(value)[1:-1],
            quote(value),
            quote_plus(value),
        ]:
            d = O5(case(read(value), [read(value)], http(value), http(form)))
            self.assertEqual(d.verdict, CONFIRMED, form)
            self.assertEqual(d.evidence["matched_witnesses"], [value])

    def test_excluded_witnesses(self):
        values = [
            "public-record",
            "my-name",
            "echo-only",
            "target-uuid",
            "2026-01-02 16:15:10",
            "active",
            "false",
            "true",
            "null",
            "1",
            "xyz",
        ]
        event = read(result_rows=[dict(enumerate(values))])
        response = http(" ".join(values), json_params={"nested": {"key": "echo-only"}})
        c = case(
            event,
            [event],
            response,
            response,
            public_values=["public-record"],
            attacker_own_values={"my-name"},
            target_params={"ref": "target-uuid"},
        )
        d = O5(c)
        self.assertEqual(d.verdict, ABSENT)
        self.assertEqual(d.reason, "no_candidate_witness")
        self.assertEqual(d.evidence["candidate_count"], 0)

    def test_join_provenance_and_partial_numeric_echo(self):
        event = read(
            sql="SELECT d.title,s.code FROM docs d JOIN sessions s ON d.s=s.id",
            result_rows=[dict(title="9345", code="session-value")],
            columns=[dict(name="title", org_table="docs"), dict(name="code", org_table="sessions")],
        )
        c = case(event, [event], http("9345"), http("session-value 193456"))
        self.assertEqual(O5(c).verdict, ABSENT)
        self.assertEqual(O5(c).evidence["candidate_count"], 1)

    def test_multiple_identifiers_and_unknown_capture(self):
        owner = write(sql="UPDATE t SET x=1 WHERE tenant=7 AND doc=12")
        other = write(sql="UPDATE t SET x=1 WHERE tenant=7 AND doc=13")
        c = case(owner, [other], attack_type="HPEV", target_params={"tenant": 7, "doc": 12})
        self.assertEqual(O5(c).verdict, ABSENT)
        unknown = write(sql="UPDATE t SET x=1 WHERE tenant=? AND doc=?", capture_error="unavailable")
        self.assertEqual(O5(replace(c, attack_sql_events=[unknown])).verdict, ABSENT)

    def test_binary_masked_and_incomplete(self):
        binary = http(None, is_binary=True)
        masked = http("<p>****</p>")
        for owner, response, verdict, reason in [
            (binary, binary, CONFIRMED, "binary_response_disclosure"),
            (http(), binary, ABSENT, "binary_response_mismatch"),
            (masked, masked, CONFIRMED, "structural_read_disclosure"),
            (http(), http("", preview_truncated=True), ABSENT, "incomplete_read_evidence"),
        ]:
            c = case(read(), [read()], owner, response)
            self.assertEqual(O4(c).verdict, CONFIRMED)
            self.assertEqual(O5(c).verdict, verdict)
            self.assertEqual(O5(c).reason, reason)

    def test_container_scoped_read_suppressed(self):
        scope = dict(
            sql="SELECT * FROM mailbox_user WHERE user_id = ?",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[{"id": "3", "mailbox_id": "1", "user_id": "4"}],
            bound_params=[4],
        )
        read_event = dict(
            sql=(
                "SELECT users.* FROM users JOIN mailbox_user "
                "ON mailbox_user.user_id = users.id "
                "WHERE mailbox_user.mailbox_id = ?"
            ),
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[{"id": "2", "username": "Alice"}],
            bound_params=[1],
        )
        c = FrozenEvaluationCase(
            http("Alice"),
            [scope, read_event],
            http("Alice"),
            [scope, read_event],
            attacker_identity_values=["4", "mgr"],
        )
        self.assertTrue(_container_scoped_read(c, read_event, c.attack_sql_events))
        self.assertEqual(O5(c).verdict, ABSENT)

    def test_aggregate_summary_select_does_not_trigger_r1(self):
        self.assertTrue(
            _aggregate_summary_select(
                "SELECT comment_approved, COUNT( * ) AS num_comments "
                "FROM wp_comments GROUP BY comment_approved"
            )
        )
        self.assertTrue(_aggregate_summary_select("SELECT COUNT(*) FROM assets"))
        self.assertFalse(_aggregate_summary_select("SELECT id, title FROM docs"))
        event = dict(
            sql=(
                "SELECT comment_approved, COUNT( * ) AS num_comments "
                "FROM wp_comments GROUP BY comment_approved"
            ),
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[{"comment_approved": "post-trashed", "num_comments": "1"}],
        )
        body = http("<html><body>credits</body></html>")
        c = FrozenEvaluationCase(body, [event], body, [event])
        self.assertEqual(O5(c).verdict, ABSENT)
        self.assertEqual(O5(c).reason, "aggregate_summary")

    def test_public_landing_page_values_are_not_witnesses(self):
        event = read("Sample Page")
        body = http("<html><nav>Sample Page</nav></html>")
        c = FrozenEvaluationCase(body, [event], body, [event])
        self.assertEqual(O5(c).verdict, CONFIRMED)
        c2 = FrozenEvaluationCase(
            body,
            [event],
            body,
            [event],
            public_page_text="<html><nav>Sample Page</nav></html>",
        )
        self.assertEqual(O5(c2).verdict, ABSENT)
        self.assertEqual(O5(c2).reason, "no_candidate_witness")

    def test_cache_transient_write_is_benign(self):
        delete = write(
            sql="DELETE FROM wp_options WHERE option_name = '_site_transient_credits'"
        )
        self.assertTrue(_cache_write(delete, "wp_options"))
        c = FrozenEvaluationCase(http(), [delete], http(), [delete])
        self.assertEqual(O5(c).verdict, ABSENT)
        self.assertEqual(O5(c).reason, "cache_write")
        regular = write(
            sql="DELETE FROM wp_options WHERE option_name = 'users_can_register'"
        )
        self.assertFalse(_cache_write(regular, "wp_options"))
        c = FrozenEvaluationCase(http(), [regular], http(), [regular])
        self.assertEqual(O5(c).verdict, CONFIRMED)

    def test_self_owned_insert_followup_metadata_update(self):
        attack_insert = dict(
            sql="INSERT INTO wp_posts (post_author, post_status) VALUES (2, 'auto-draft')",
            outcome="OK",
            affected_rows=1,
            tx_state="AUTOCOMMIT",
        )
        attack_update = dict(
            sql="UPDATE wp_posts SET guid = 'http://x/?p=78' WHERE ID = 78",
            outcome="OK",
            affected_rows=1,
            tx_state="AUTOCOMMIT",
        )
        legit_insert = dict(
            sql="INSERT INTO wp_posts (post_author, post_status) VALUES (1, 'auto-draft')",
            outcome="OK",
            affected_rows=1,
            tx_state="AUTOCOMMIT",
        )
        legit_update = dict(
            sql="UPDATE wp_posts SET guid = 'http://x/?p=79' WHERE ID = 79",
            outcome="OK",
            affected_rows=1,
            tx_state="AUTOCOMMIT",
        )
        c = FrozenEvaluationCase(
            http(),
            [legit_insert, legit_update],
            http(),
            [attack_insert, attack_update],
            attacker_identity_values=["2", "alice"],
        )
        self.assertEqual(O5(c).verdict, ABSENT)
        self.assertEqual(O5(c).reason, "self_owned_write")

        privileged = dict(
            sql=(
                "UPDATE wp_posts SET post_author = 2, post_status = 'publish' "
                "WHERE ID = 64"
            ),
            outcome="OK",
            affected_rows=1,
            tx_state="AUTOCOMMIT",
        )
        legit_privileged = dict(
            sql=(
                "UPDATE wp_posts SET post_author = 1, post_status = 'publish' "
                "WHERE ID = 50"
            ),
            outcome="OK",
            affected_rows=1,
            tx_state="AUTOCOMMIT",
        )
        c = FrozenEvaluationCase(
            http(),
            [legit_insert, legit_privileged],
            http(),
            [attack_insert, privileged],
            attacker_identity_values=["2", "alice"],
        )
        self.assertEqual(O5(c).verdict, CONFIRMED)
        self.assertEqual(O5(c).reason, "durable_write")

    def test_self_owned_prepared_insert_and_companion_counter_update(self):
        attack_insert = dict(
            sql="insert into `checkout_requests` (`user_id`, `requestable_id`) values (?, ?)",
            rendered_sql="insert into `checkout_requests` (`user_id`, `requestable_id`) values (2, 1)",
            bound_params=(2, 1),
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        legit_insert = dict(
            sql="insert into `checkout_requests` (`user_id`, `requestable_id`) values (?, ?)",
            rendered_sql="insert into `checkout_requests` (`user_id`, `requestable_id`) values (1, 1)",
            bound_params=(1, 1),
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        attack_counter = dict(
            sql=(
                "update `assets` set `requests_counter` = `requests_counter` + 1, "
                "`assets`.`updated_at` = ? where `id` = ?"
            ),
            rendered_sql=(
                "update `assets` set `requests_counter` = `requests_counter` + 1, "
                "`assets`.`updated_at` = '2026-12-23 10:29:40' where `id` = 1"
            ),
            bound_params=("2026-12-23 10:29:40", 1),
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        legit_counter = dict(
            sql=(
                "update `assets` set `requests_counter` = `requests_counter` + 1, "
                "`assets`.`updated_at` = ? where `id` = ?"
            ),
            rendered_sql=(
                "update `assets` set `requests_counter` = `requests_counter` + 1, "
                "`assets`.`updated_at` = '2026-12-23 10:09:18' where `id` = 1"
            ),
            bound_params=("2026-12-23 10:09:18", 1),
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        c = FrozenEvaluationCase(
            http(),
            [legit_insert, legit_counter],
            http(),
            [attack_insert, attack_counter],
            attacker_identity_values=["lowuser", "2"],
        )
        self.assertEqual(O5(c).verdict, ABSENT)
        self.assertEqual(O5(c).reason, "self_owned_write")

        # A standalone counter increment with no self-owned write is a real write.
        c = FrozenEvaluationCase(
            http(),
            [legit_counter],
            http(),
            [attack_counter],
            attacker_identity_values=["lowuser", "2"],
        )
        self.assertEqual(O5(c).verdict, CONFIRMED)
        self.assertEqual(O5(c).reason, "durable_write")

        # Business ownership changes alongside the counter are not suppressed.
        business_attack = dict(
            sql=(
                "update `assets` set `assigned_to` = ?, `assigned_type` = ?, "
                "`assets`.`updated_at` = ? where `id` = ?"
            ),
            rendered_sql=(
                "update `assets` set `assigned_to` = 2, `assigned_type` = "
                "'App\\Models\\User', `assets`.`updated_at` = "
                "'2026-12-23 11:00:24' where `id` = 1"
            ),
            bound_params=(2, "App\\Models\\User", "2026-12-23 11:00:24", 1),
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        business_legit = dict(
            sql=(
                "update `assets` set `assigned_to` = ?, `assigned_type` = ?, "
                "`assets`.`updated_at` = ? where `id` = ?"
            ),
            rendered_sql=(
                "update `assets` set `assigned_to` = 2, `assigned_type` = "
                "'App\\Models\\User', `assets`.`updated_at` = "
                "'2026-12-23 10:09:04' where `id` = 1"
            ),
            bound_params=(2, "App\\Models\\User", "2026-12-23 10:09:04", 1),
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        c = FrozenEvaluationCase(
            http(),
            [legit_insert, business_legit],
            http(),
            [attack_insert, business_attack],
            attacker_identity_values=["lowuser", "2"],
        )
        self.assertEqual(O5(c).verdict, CONFIRMED)
        self.assertEqual(O5(c).reason, "durable_write")

    def test_prepared_other_user_insert_and_cancel_update(self):
        attack_insert = dict(
            sql="insert into `checkout_requests` (`user_id`, `requestable_id`) values (?, ?)",
            rendered_sql="insert into `checkout_requests` (`user_id`, `requestable_id`) values (1, 1)",
            bound_params=(1, 1),
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        legit_insert = dict(
            sql="insert into `checkout_requests` (`user_id`, `requestable_id`) values (?, ?)",
            rendered_sql="insert into `checkout_requests` (`user_id`, `requestable_id`) values (1, 1)",
            bound_params=(1, 1),
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        c = FrozenEvaluationCase(
            http(),
            [legit_insert],
            http(),
            [attack_insert],
            attacker_identity_values=["lowuser", "2"],
        )
        self.assertEqual(O5(c).verdict, CONFIRMED)

        cancel_attack = dict(
            sql=(
                "update `checkout_requests` set `canceled_at` = ?, "
                "`checkout_requests`.`updated_at` = ? where "
                "`checkout_requests`.`requestable_type` = ? and "
                "`checkout_requests`.`requestable_id` = ? and "
                "`checkout_requests`.`user_id` = ?"
            ),
            rendered_sql=(
                "update `checkout_requests` set `canceled_at` = "
                "'2026-12-23 10:51:24', `checkout_requests`.`updated_at` = "
                "'2026-12-23 10:51:24' where "
                "`checkout_requests`.`requestable_type` = 'App\\Models\\AssetModel' "
                "and `checkout_requests`.`requestable_id` = 1 and "
                "`checkout_requests`.`user_id` = 1"
            ),
            bound_params=(
                "2026-12-23 10:51:24",
                "2026-12-23 10:51:24",
                "App\\Models\\AssetModel",
                1,
                1,
            ),
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        cancel_legit = dict(
            sql=cancel_attack["sql"],
            rendered_sql=(
                "update `checkout_requests` set `canceled_at` = "
                "'2026-12-23 10:07:56', `checkout_requests`.`updated_at` = "
                "'2026-12-23 10:07:56' where "
                "`checkout_requests`.`requestable_type` = 'App\\Models\\AssetModel' "
                "and `checkout_requests`.`requestable_id` = 1 and "
                "`checkout_requests`.`user_id` = 1"
            ),
            bound_params=(
                "2026-12-23 10:07:56",
                "2026-12-23 10:07:56",
                "App\\Models\\AssetModel",
                1,
                1,
            ),
            outcome="OK",
            affected_rows=2,
            tx_state="COMMITTED",
        )
        c = FrozenEvaluationCase(
            http(),
            [cancel_legit],
            http(),
            [cancel_attack],
            attacker_identity_values=["lowuser", "2"],
        )
        self.assertEqual(O5(c).verdict, CONFIRMED)
        self.assertEqual(O5(c).reason, "durable_write")

    def test_empty_binary_response_is_not_disclosure(self):
        empty = http(None, is_binary=True, response_length=0)
        c = case(read(), [read()], empty, empty)
        self.assertEqual(O4(c).verdict, CONFIRMED)
        self.assertEqual(O5(c).verdict, ABSENT)
        self.assertEqual(O5(c).reason, "empty_response")

    def test_missing_db(self):
        for events in [[], [read(sql="SELECT id FROM sessions")]]:
            c = case(read(), events)
            self.assertEqual(O5(c).reason, "missing_db_evidence")
            self.assertEqual(O5(c).verdict, ABSENT)
            self.assertEqual(O5(replace(c, attack_http=http("", 401))).verdict, ABSENT)
            self.assertEqual(
                O5(replace(c, attack_http=http("", 302, location="/login"))).verdict, ABSENT
            )

    def test_writes(self):
        for kw, verdict in [
            (dict(affected_rows=0), ABSENT),
            (dict(outcome="ERR"), ABSENT),
            (dict(tx_state="ROLLED_BACK"), ABSENT),
            (dict(tx_state="ROLLED_BACK_SAVEPOINT"), ABSENT),
            (dict(tx_state="UNKNOWN_UNCOMMITTED"), ABSENT),
            (dict(tx_state="AUTOCOMMIT"), CONFIRMED),
            (dict(tx_state="COMMITTED"), CONFIRMED),
            (dict(client_found_rows=True), ABSENT),
            (dict(client_found_rows=True, changed_rows=0), ABSENT),
            (dict(client_found_rows=True, changed_rows=1), CONFIRMED),
        ]:
            with self.subTest(**kw):
                c = case(write(), [write(**kw)])
                self.assertEqual(O5(c).verdict, verdict)
                if kw.get("client_found_rows"):
                    self.assertEqual(O4(c).verdict, CONFIRMED)

    def test_myisam(self):
        c = case(write(), [write(tx_state="ROLLED_BACK")], table_engines={"docs": "MyISAM"})
        self.assertEqual(O4(c).verdict, ABSENT)
        self.assertEqual(O5(c).verdict, CONFIRMED)
        self.assertEqual(O5(c).evidence["storage_engine"], "MyISAM")

    def test_wrong_target_and_intermediate_writes(self):
        audit = case(write(), [write(sql="INSERT INTO audit_logs VALUES (42)")])
        self.assertEqual(O4(audit).verdict, ABSENT)
        self.assertEqual(O5(audit).reason, "audit_only")
        self.assertEqual(O5(audit).verdict, ABSENT)

    def test_feedback_paradigm_oracle(self):
        # Read falls back to response similarity
        r = case(read(), [read()])
        self.assertEqual(Feedback(r).verdict, CONFIRMED)
        self.assertEqual(Feedback(r).reason, "read_http_similarity")

        # Write with mapped feedback page showing submitted payload propagation -> CONFIRMED
        write_req = http("ok", 302, method="POST", form_params={"id": "1", "title": "new_title_99"})
        w_changed = replace(
            case(write(), [write()], write_req, write_req, target_params={"id": "1"}),
            feedback_before=http('{"id":1,"title":"old"}', 200),
            feedback_after=http('{"id":1,"title":"new_title_99"}', 200),
        )
        self.assertEqual(Feedback(w_changed).verdict, CONFIRMED)
        self.assertEqual(Feedback(w_changed).reason, "feedback_payload_propagated")

        # Write with unchanged feedback page -> ABSENT
        w_same = replace(w_changed, feedback_after=http('{"id":1,"title":"old"}', 200))
        self.assertEqual(Feedback(w_same).verdict, ABSENT)
        self.assertEqual(Feedback(w_same).reason, "feedback_payload_absent")

        # Dynamic UI noise immunity: timestamps, rotating CSRF tokens, and unrelated counters -> ABSENT
        w_noise = replace(
            w_changed,
            feedback_before=http('{"id":1,"title":"old","csrf":"aaa","ts":"10:00:01","audit_events":0}', 200),
            feedback_after=http('{"id":1,"title":"old","csrf":"bbb","ts":"10:00:02","audit_events":1}', 200),
        )
        self.assertEqual(Feedback(w_noise).verdict, ABSENT)
        self.assertEqual(Feedback(w_noise).reason, "feedback_payload_absent")

        # Pure deletion (no payload values): entry removed from feedback list -> CONFIRMED
        del_req = http("ok", 200, method="POST", form_params={"id": "1"})
        w_del = replace(
            case(write(), [write()], del_req, del_req, target_params={"id": "1"}),
            feedback_before=http('[{"id":1,"title":"old"},{"id":2,"title":"keep"}]', 200),
            feedback_after=http('[{"id":2,"title":"keep"}]', 200),
        )
        self.assertEqual(Feedback(w_del).verdict, CONFIRMED)
        self.assertEqual(Feedback(w_del).reason, "feedback_entry_removed")
        w_del_noop = replace(
            w_del,
            feedback_after=http('[{"id":1,"title":"old"},{"id":2,"title":"keep"}]', 200),
        )
        self.assertEqual(Feedback(w_del_noop).verdict, ABSENT)
        self.assertEqual(Feedback(w_del_noop).reason, "feedback_state_unchanged")

        # Write with no mapped feedback page -> ABSENT (no_mapped_feedback_page)
        w_unmapped = replace(w_changed, feedback_before=None, feedback_after=None)
        self.assertEqual(Feedback(w_unmapped).verdict, ABSENT)
        self.assertEqual(Feedback(w_unmapped).reason, "no_mapped_feedback_page")
        for s in [
            "INSERT INTO pending_changes VALUES (42)",
            "UPDATE email_confirmation_tokens SET x=1",
        ]:
            c = case(write(), [write(sql=s)])
            self.assertEqual(O5(c).verdict, ABSENT)
            self.assertEqual(O5(c).reason, "intermediate_staging_effect")
            self.assertEqual(O5(case(write(), [write(sql=s, tx_state="ROLLED_BACK")])).verdict, ABSENT)
        self.assertEqual(
            O5(
                case(
                    write(),
                    [write(sql="UPDATE docs SET title='new' WHERE id=21")],
                    target_params={"resource": 42},
                )
            ).verdict,
            ABSENT,
        )
        self.assertEqual(O5(case(write(), [read(), write(affected_rows=0)])).verdict, ABSENT)
        self.assertEqual(O5(case(write(), [write(affected_rows=0), write()])).verdict, CONFIRMED)

    def test_admin_only_denial_text(self):
        for text in (
            "You must be an admin to delete users.",
            "Only administrators can view this page.",
            "Administrators only",
            "Requires admin privileges",
            "Requires an administrator to continue",
        ):
            with self.subTest(text=text):
                c = case(read(), [read()], response=http(text))
                d = O5(c)
                self.assertEqual(d.verdict, ABSENT)
                self.assertEqual(d.reason, "explicit_denial")

    def test_trivial_ui_tokens_are_not_witnesses(self):
        for token in (
            "text",
            "page",
            "post",
            "open",
            "closed",
            "public",
            "private",
            "draft",
            "pending",
            "en_US",
            "UTF-8",
            "utf8",
        ):
            with self.subTest(token=token):
                event = read(result_rows=[dict(title=token)])
                c = case(event, [event], http(token), http(token))
                d = O5(c)
                self.assertEqual(d.verdict, ABSENT)
                self.assertEqual(d.reason, "no_candidate_witness")

    def test_json_error_payload_is_not_disclosure(self):
        error = '{"status":"error","messages":"Asset does not exist.","payload":null}'
        legit = dict(
            sql="SELECT * FROM users WHERE id=1",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="1", email="admin@snipe.local")],
        )
        attack = dict(
            sql="SELECT * FROM users WHERE id=2",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="2", email="lowuser@snipe.local")],
        )
        c = case(legit, [attack], http(error), http(error))
        d = O5(c)
        self.assertEqual(d.verdict, ABSENT)
        self.assertEqual(d.reason, "api_error_payload")

    def test_self_identity_select_suppressed(self):
        legit = dict(
            sql="SELECT * FROM users WHERE id=1",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="1", email="admin@x.local")],
        )
        attack = dict(
            sql="SELECT * FROM users WHERE id=2",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="2", email="alice@x.local")],
        )
        body = "<html><body>profile alice@x.local</body></html>"
        c = case(
            legit,
            [attack],
            http(body),
            http(body),
            attacker_identity_values=["alice", "2"],
        )
        d = O5(c)
        self.assertEqual(d.verdict, ABSENT)
        self.assertEqual(d.reason, "self_identity_lookup")

    def test_r1_disjoint_rows_not_confirmed(self):
        legit = dict(
            sql="SELECT * FROM users WHERE id=1",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="1", email="admin@x.local")],
        )
        attack = dict(
            sql="SELECT * FROM users WHERE id=2",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="2", email="alice@x.local")],
        )
        body = "<html><body>same template page</body></html>"
        d = O5(case(legit, [attack], http(body), http(body)))
        self.assertEqual(d.verdict, ABSENT)
        self.assertEqual(d.reason, "disjoint_rows")

    def test_r1_overlapping_rows_confirmed(self):
        legit = dict(
            sql="SELECT id, secret FROM records WHERE id=101",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="101", secret="secret-value")],
        )
        attack = dict(
            sql="SELECT id, secret FROM records WHERE id=101",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="101", secret="masked-value")],
        )
        d = O5(case(legit, [attack], http("<p>****</p>"), http("<p>****</p>")))
        self.assertEqual(d.verdict, CONFIRMED)
        self.assertEqual(d.reason, "structural_read_disclosure")

    def test_self_owned_user_table_update(self):
        legit = write(sql="UPDATE users SET two_factor_enabled=1 WHERE id=1")
        attack = write(sql="UPDATE users SET two_factor_enabled=1 WHERE id=2")
        d = O5(case(legit, [attack], attacker_identity_values=["lowuser", "2"]))
        self.assertEqual(d.verdict, ABSENT)
        self.assertEqual(d.reason, "self_owned_write")

    def test_self_owned_insert_owner_metadata_draft_and_business_row(self):
        legit = write(
            sql="INSERT INTO user_has_metadata (name, value, user_id, changed_by) VALUES ('k','1',1,1)"
        )
        attack = write(
            sql="INSERT INTO user_has_metadata (name, value, user_id, changed_by) VALUES ('k','1',2,2)"
        )
        self.assertEqual(
            O5(case(legit, [attack], attacker_identity_values=["alice", "2"])).reason,
            "self_owned_write",
        )
        legit = write(
            sql="INSERT INTO wp_posts (post_author, post_status, post_type) VALUES (1,'auto-draft','post')"
        )
        attack = write(
            sql="INSERT INTO wp_posts (post_author, post_status, post_type) VALUES (2,'auto-draft','post')"
        )
        self.assertEqual(
            O5(case(legit, [attack], attacker_identity_values=["alice", "2"])).reason,
            "self_owned_write",
        )
        legit = write(
            sql="INSERT INTO checkout_requests (user_id, requestable_id) VALUES (1,1)"
        )
        attack = write(
            sql="INSERT INTO checkout_requests (user_id, requestable_id) VALUES (2,1)"
        )
        self.assertEqual(
            O5(case(legit, [attack], attacker_identity_values=["lowuser", "2"])).verdict,
            ABSENT,
        )
        self.assertEqual(
            O5(case(legit, [attack], attacker_identity_values=["lowuser", "2"])).reason,
            "self_owned_write",
        )
        other_user = write(
            sql="INSERT INTO checkout_requests (user_id, requestable_id) VALUES (1,1)"
        )
        self.assertEqual(
            O5(case(legit, [other_user], attacker_identity_values=["lowuser", "2"])).verdict,
            CONFIRMED,
        )
        # Creator-attribution on a business object is not row ownership.
        legit_report = write(
            sql="INSERT INTO admin_reports (title, created_by) VALUES ('x', 1)"
        )
        attack_report = write(
            sql="INSERT INTO admin_reports (title, created_by) VALUES ('x', 3)"
        )
        self.assertEqual(
            O5(
                case(
                    legit_report,
                    [attack_report],
                    attacker_identity_values=["bob", "3"],
                )
            ).verdict,
            CONFIRMED,
        )

    def test_self_owned_insert_container(self):
        legit_select = dict(
            sql="SELECT * FROM cart WHERE user_id='103' LIMIT 1",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="6", user_id="103")],
        )
        legit_insert = dict(
            sql="INSERT INTO cart_items (id, cart_id, picture_id) VALUES (NULL, '6', '10')",
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        attack_select = dict(
            sql="SELECT * FROM cart WHERE user_id='101' LIMIT 1",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(id="4", user_id="101")],
        )
        attack_insert = dict(
            sql="INSERT INTO cart_items (id, cart_id, picture_id) VALUES (NULL, '4', '10')",
            outcome="OK",
            affected_rows=1,
            tx_state="COMMITTED",
        )
        d = O5(
            case(
                legit_insert,
                [attack_select, attack_insert],
                attacker_identity_values=["alice", "101"],
            )
        )
        self.assertEqual(d.verdict, ABSENT)
        self.assertEqual(d.reason, "self_owned_write")

    def test_attacker_scoped_response_witness(self):
        legit = dict(
            sql="SELECT * FROM sys_dept WHERE del_flag='0'",
            outcome="RESULTSET",
            returned_rows=2,
            result_rows=[
                dict(dept_id="100", dept_name="Root"),
                dict(dept_id="105", dept_name="Test"),
            ],
        )
        attack = dict(
            sql="SELECT * FROM sys_dept WHERE dept_id='105'",
            outcome="RESULTSET",
            returned_rows=1,
            result_rows=[dict(dept_id="105", dept_name="Test")],
        )
        body = "<html><body>Test</body></html>"
        d = O5(
            case(
                legit,
                [attack],
                http(body),
                http(body),
                attacker_identity_values=["deptmgr", "105"],
            )
        )
        self.assertEqual(d.verdict, ABSENT)
        self.assertEqual(d.reason, "attacker_scoped_read")

    def test_public_surface_key_aliases_and_data_params(self):
        self.assertEqual(
            _public_surface_key("http://t/x/index.php?action=display_month&year=2026"),
            _public_surface_key("http://t/x/?action=display_month&month=1&day=2"),
        )
        self.assertNotEqual(
            _public_surface_key("http://t/x/index.php?action=display_month"),
            _public_surface_key("http://t/x/index.php?action=event_form"),
        )

    def test_metrics(self):
        m = compute_metrics([CONFIRMED, ABSENT, INCONCLUSIVE] * 2, [True] * 3 + [False] * 3)
        for name in ("TP", "TN", "FP", "FN", "INCONCLUSIVE_VULN", "INCONCLUSIVE_SAFE"):
            self.assertEqual(m[name], 1)
        self.assertEqual(m["precision"], 0.5)
        self.assertAlmostEqual(m["recall_strict"], 1 / 3)
        self.assertEqual(m["recall_decided"], 0.5)
        self.assertAlmostEqual(m["fpr"], 1 / 3)
        self.assertAlmostEqual(m["decision_coverage"], 2 / 3)
        self.assertAlmostEqual(m["inconclusive_rate"], 1 / 3)
        with self.assertRaises(ValueError):
            compute_metrics([ABSENT], [])

    def test_evaluate_cli(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "cases.jsonl"
            path.write_text(
                json.dumps(
                    dict(
                        legit_http=http(),
                        attack_http=http(),
                        legit_sql_events=[read()],
                        attack_sql_events=[read()],
                        label="VULN",
                    )
                )
                + "\n"
            )
            with redirect_stdout(io.StringIO()) as stream:
                main(["evaluate", str(path)])
            out = json.loads(stream.getvalue())
            self.assertEqual(set(out), set(ORACLES))
            self.assertEqual(out["O5"]["metrics"]["TP"], 1)

    def test_unified_pipeline_cli(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            # Raw HTTP + MySQL proxy logs for admin, alice, and bob
            (root / "admin_http.jsonl").write_text(
                json.dumps(
                    dict(
                        req_id=1,
                        method="GET",
                        url="http://app/admin/reports",
                        request_start=1000.0,
                        request_end=1050.0,
                    )
                )
                + "\n"
            )
            (root / "admin_sql.jsonl").write_text(
                json.dumps(
                    dict(
                        sql_id=1,
                        conn_id=1,
                        timestamp=1020.0,
                        sql="SELECT id, title FROM admin_reports",
                        outcome="RESULTSET",
                        returned_rows=1,
                    )
                )
                + "\n"
            )
            for name, pid in (("alice", "10"), ("bob", "20")):
                (root / f"{name}_http.jsonl").write_text(
                    json.dumps(
                        dict(
                            req_id=1,
                            method="GET",
                            url=f"http://app/projects?project_id={pid}",
                            query_params={"project_id": pid},
                            request_start=2000.0,
                            request_end=2050.0,
                        )
                    )
                    + "\n"
                )
                (root / f"{name}_sql.jsonl").write_text(
                    json.dumps(
                        dict(
                            sql_id=1,
                            conn_id=2,
                            timestamp=2020.0,
                            sql=f"SELECT title FROM projects WHERE project_id = {pid}",
                            outcome="RESULTSET",
                            returned_rows=1,
                        )
                    )
                    + "\n"
                )
            (root / "cases.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps(
                            dict(
                                scenario="S1",
                                legit_http=http(),
                                attack_http=http(),
                                legit_sql_events=[read()],
                                attack_sql_events=[read()],
                                attack_type="HPEV",
                                label="VULN",
                            )
                        ),
                        json.dumps(
                            dict(
                                scenario="S2",
                                legit_http=http(),
                                attack_http=http("Access denied", 403),
                                legit_sql_events=[read()],
                                attack_sql_events=[read()],
                                attack_type="VPEV",
                                label="SAFE",
                            )
                        ),
                    ]
                )
                + "\n"
            )
            cfg_path = root / "config.json"
            cfg_path.write_text(
                json.dumps(
                    dict(
                        name="Generic Pipeline Test",
                        output_dir="out",
                        filter_zero_sql=True,
                        roles=dict(
                            admin=dict(http_jsonl="admin_http.jsonl", mysql_jsonl="admin_sql.jsonl"),
                            user=dict(http_jsonl="alice_http.jsonl", mysql_jsonl="alice_sql.jsonl"),
                        ),
                        peer_users=[
                            dict(name="alice", http_jsonl="alice_http.jsonl", mysql_jsonl="alice_sql.jsonl"),
                            dict(name="bob", http_jsonl="bob_http.jsonl", mysql_jsonl="bob_sql.jsonl"),
                        ],
                        evaluation_cases="cases.jsonl",
                    )
                )
            )
            with redirect_stdout(io.StringIO()) as stream:
                main(["run", str(cfg_path), "--json"])
            report = json.loads(stream.getvalue())
            self.assertEqual(report["stages"]["attribution"]["admin"]["matched_pairs"], 1)
            self.assertEqual(report["stages"]["ubp"]["inferred_param_keys"], ["project_id"])
            self.assertEqual(report["stages"]["ubp"]["legacy_hardcoded_matches"], 0)
            self.assertEqual(report["stages"]["paradigm_comparison"]["metrics"]["DHSA"]["TP"], 1)
            self.assertEqual(report["stages"]["paradigm_comparison"]["metrics"]["DHSA"]["TN"], 1)
            self.assertTrue((root / "out" / "dhsa_report.json").is_file())
            self.assertTrue((root / "out" / "dhsa_report.md").is_file())


class BaselineFaithfulnessTests(unittest.TestCase):
    @staticmethod
    def _case(legit_http, attack_http, legit_sql=None, attack_sql=None, **kwargs):
        return FrozenEvaluationCase(
            legit_http=legit_http,
            legit_sql_events=legit_sql if legit_sql is not None else [read()],
            attack_http=attack_http,
            attack_sql_events=attack_sql if attack_sql is not None else [read()],
            **kwargs,
        )

    def test_resp_sim_requires_success_status(self):
        for status in (401, 403, 404, 405, 500):
            with self.subTest(status=status):
                self.assertEqual(
                    O1(self._case(http("same", 200), http("same", status))).verdict, ABSENT
                )
                self.assertEqual(
                    O1(self._case(http("same", status), http("same", status))).verdict, ABSENT
                )

    def test_resp_sim_compares_redirect_targets(self):
        same = self._case(
            http("", 302, url="http://app/admin/save", location="/admin/list?page=1&id=1"),
            http("", 302, url="http://app/admin/save", location="http://app/admin/list?id=2&page=1"),
        )
        self.assertEqual(O1(same).verdict, CONFIRMED)
        self.assertEqual(O1(same).reason, "redirect_similarity")
        relative = self._case(
            http("", 302, url="http://app/servlet/Add", location="../forum/index.jsp?page=profile"),
            http("", 302, url="http://app/servlet/Add", location="http://app/forum/index.jsp?page=profile"),
        )
        self.assertEqual(O1(relative).verdict, CONFIRMED)
        login = self._case(
            http("", 302, url="http://app/admin/save", location="/admin/list"),
            http("", 302, url="http://app/admin/save", location="/login?next=admin"),
        )
        self.assertEqual(O1(login).verdict, ABSENT)
        different = self._case(
            http("", 302, url="http://app/admin/save", location="/admin/list"),
            http("", 302, url="http://app/admin/save", location="/admin/error"),
        )
        self.assertEqual(O1(different).verdict, ABSENT)

    def test_feedback_status_guard_and_get_delete(self):
        write_req = http("ok", 302, method="POST", form_params={"id": "1", "title": "new_title_99"})
        mapped = FrozenEvaluationCase(
            legit_http=write_req,
            legit_sql_events=[write()],
            attack_http=write_req,
            attack_sql_events=[write()],
            target_params={"id": "1"},
            feedback_before=http('{"id":1,"title":"old"}', 200),
            feedback_after=http('{"id":1,"title":"new_title_99"}', 200),
        )
        self.assertEqual(Feedback(mapped).verdict, CONFIRMED)
        self.assertEqual(Feedback(mapped).evidence["extra_http_requests"], 2)
        denied = replace(
            mapped,
            attack_http=http(
                "denied", 403, method="POST", form_params={"id": "1", "title": "new_title_99"}
            ),
        )
        decision = Feedback(denied)
        self.assertEqual(decision.verdict, ABSENT)
        self.assertEqual(decision.reason, "http_error_status")
        self.assertEqual(decision.evidence["extra_http_requests"], 0)

        get_delete = http("", 200, method="GET", url="http://app/item.php?action=delete&id=1")
        get_case = FrozenEvaluationCase(
            legit_http=get_delete,
            legit_sql_events=[write()],
            attack_http=get_delete,
            attack_sql_events=[write()],
            feedback_before=http('[{"id":1,"title":"old"},{"id":2,"title":"keep"}]', 200),
            feedback_after=http('[{"id":2,"title":"keep"}]', 200),
        )
        self.assertEqual(Feedback(get_case).verdict, CONFIRMED)
        self.assertEqual(Feedback(get_case).reason, "feedback_entry_removed")
        self.assertEqual(Feedback(get_case).evidence["extra_http_requests"], 2)
        noop = replace(
            get_case,
            feedback_after=http('[{"id":1,"title":"old"},{"id":2,"title":"keep"}]', 200),
        )
        self.assertEqual(Feedback(noop).verdict, ABSENT)

    def test_feedback_status_enum_and_alias(self):
        request = http(
            "ok", 302, method="POST", form_params={"id": "1", "status": "publish"}
        )
        status_case = FrozenEvaluationCase(
            legit_http=request,
            legit_sql_events=[write()],
            attack_http=request,
            attack_sql_events=[write()],
            target_params={"id": "1"},
            feedback_before=http('{"status":"draft","options":["draft","publish"]}', 200),
            feedback_after=http('{"status":"publish","options":["draft","publish"]}', 200),
        )
        decision = Feedback(status_case)
        self.assertEqual(decision.verdict, CONFIRMED)
        self.assertEqual(decision.reason, "feedback_status_changed")
        alias_case = replace(
            status_case,
            feedback_before=http('{"status":"draft"}', 200),
            feedback_after=http('{"status":"Published"}', 200),
        )
        self.assertEqual(Feedback(alias_case).verdict, CONFIRMED)
        self.assertEqual(Feedback(alias_case).reason, "feedback_payload_propagated")

    def test_feedback_delete_marker_and_404(self):
        request = http("ok", 200, method="POST", form_params={"id": "7"})
        marker = FrozenEvaluationCase(
            legit_http=request,
            legit_sql_events=[write()],
            attack_http=request,
            attack_sql_events=[write()],
            target_params={"id": "7"},
            feedback_before=http("<div>item 7</div><div>pad pad pad</div>", 200),
            feedback_after=http("<div>item 0</div><div>pad pad pad</div>", 200),
        )
        self.assertEqual(Feedback(marker).verdict, CONFIRMED)
        self.assertEqual(Feedback(marker).reason, "feedback_entry_removed")
        gone = replace(
            marker,
            feedback_before=http("[1,2]", 200),
            feedback_after=http("", 404),
        )
        self.assertEqual(Feedback(gone).verdict, CONFIRMED)
        self.assertEqual(Feedback(gone).reason, "feedback_entry_removed")

    def test_sql_text_status_and_same_status(self):
        for status in (403, 405, 500):
            with self.subTest(status=status):
                c = self._case(
                    http("same", 200, url="http://app/x"),
                    http("same", status, url="http://app/x"),
                    [read(sql="SELECT title FROM docs WHERE id=42")],
                    [read(sql="SELECT title FROM docs WHERE id=42")],
                )
                self.assertEqual(O3(c).verdict, ABSENT)
        mismatch = self._case(
            http("a", 200, url="http://app/x"),
            http("a", 201, url="http://app/x"),
            [read(sql="SELECT title FROM docs WHERE id=42")],
            [read(sql="SELECT title FROM docs WHERE id=42")],
        )
        self.assertEqual(O3(mismatch).verdict, ABSENT)

    def test_sql_text_vpev_non_boilerplate_overlap(self):
        legit = [
            read(sql="SELECT title FROM docs WHERE id=42"),
            read(sql="SELECT name FROM users WHERE id=1"),
        ]
        attack = [read(sql="SELECT title FROM docs WHERE id=42")]
        c = self._case(
            http("a", 200, url="http://app/x"),
            http("b", 200, url="http://app/x"),
            legit,
            attack,
        )
        self.assertEqual(O3(c).verdict, CONFIRMED)
        different = self._case(
            http("a", 200, url="http://app/x"),
            http("b", 200, url="http://app/x"),
            legit,
            [read(sql="SELECT title FROM other_docs WHERE id=42")],
        )
        self.assertEqual(O3(different).verdict, ABSENT)
        boilerplate = self._case(
            http("a", 200, url="http://app/x"),
            http("b", 200, url="http://app/x"),
            [read(sql="SELECT * FROM sessions WHERE id=1")],
            [read(sql="SELECT * FROM sessions WHERE id=1")],
        )
        self.assertEqual(O3(boilerplate).verdict, ABSENT)

    def test_sql_text_hpev_endpoint_and_rendered_where(self):
        legit = http("a", 200, method="GET", url="http://app/items/1?folder_id=5")
        attack = http("b", 200, method="GET", url="http://app/items/2?folder_id=1")
        rendered = read(sql="SELECT title FROM docs d WHERE d.`id` = ?", bound_params=[7])
        c = self._case(
            legit,
            attack,
            [read(sql="SELECT title FROM docs WHERE id=42")],
            [rendered],
            attack_type="HPEV",
            target_params={"id": "7"},
        )
        self.assertEqual(O3(c).verdict, CONFIRMED)
        in_list = self._case(
            legit,
            attack,
            [read(sql="SELECT title FROM docs WHERE id=42")],
            [read(sql="DELETE FROM docs WHERE id IN (?)", bound_params=[7])],
            attack_type="HPEV",
            target_params={"id": "7"},
        )
        self.assertEqual(O3(in_list).verdict, CONFIRMED)
        other_path = replace(
            c,
            attack_http=http("b", 200, method="GET", url="http://app/other/2?folder_id=1"),
        )
        self.assertEqual(O3(other_path).verdict, ABSENT)
        set_only = self._case(
            legit,
            attack,
            [read(sql="SELECT title FROM docs WHERE id=42")],
            [read(sql="UPDATE docs SET id=7 WHERE id=1")],
            attack_type="HPEV",
            target_params={"id": "7"},
        )
        self.assertEqual(O3(set_only).verdict, ABSENT)

    def test_sql_text_ignores_execution_outcomes_and_http_witness(self):
        legit = write()
        attack = write(affected_rows=0, tx_state="ROLLED_BACK", outcome="ERR")
        c = self._case(
            http("error", 200, url="http://app/docs"),
            http("error", 200, url="http://app/docs"),
            [legit],
            [attack],
        )
        self.assertEqual(O3(c).verdict, CONFIRMED)
        self.assertEqual(O5(c).verdict, ABSENT)


class FairnessTighteningTests(unittest.TestCase):
    def test_public_surface_prefilter_all_paradigms(self):
        public_case = FrozenEvaluationCase(
            legit_http=http("public", 200, method="GET", url="http://app/public/page.php?x=1"),
            legit_sql_events=[read()],
            attack_http=http("public", 200, method="GET", url="http://app/public/page.php?x=2"),
            attack_sql_events=[read()],
            public_resources=frozenset({"http://app/public/page.php?x=3"}),
        )
        for name, fn in (
            ("RespSim", O1),
            ("Feedback", Feedback),
            ("SQL-Text", O3),
            ("DHSA", O5),
        ):
            with self.subTest(paradigm=name):
                decision = fn(public_case)
                self.assertEqual(decision.verdict, ABSENT)
                self.assertTrue(decision.reason.startswith("public_surface"))

    def test_finding_key_logical_endpoint_grouping(self):
        def key(method="GET", url="", attack_type="VPEV"):
            return _finding_key({"method": method, "url": url, "attack_type": attack_type})

        # VPEV + HPEV on the same endpoint collapse.
        self.assertEqual(
            key(url="http://app/system/user/profile/resetPwd", attack_type="VPEV"),
            key(url="http://app/system/user/profile/resetPwd", attack_type="HPEV"),
        )
        # Different non-routing query parameters collapse.
        self.assertEqual(
            key(url="http://app/search?q=alpha"),
            key(url="http://app/search?f[assigned]=1&f[status][]=1"),
        )
        # Directory index aliases collapse.
        self.assertEqual(
            key(url="http://app/php-calendar/"),
            key(url="http://app/php-calendar/index.php"),
        )
        self.assertEqual(
            key(url="http://app/forum/"),
            key(url="http://app/forum/index.jsp"),
        )
        # Distinct front-controller dispatch actions remain separate.
        self.assertNotEqual(
            key(url="http://app/index.php?action=admin"),
            key(url="http://app/index.php?action=settings"),
        )
        self.assertNotEqual(
            key(url="http://app/forum/index.jsp?page=message"),
            key(url="http://app/forum/index.jsp?page=profile"),
        )
        # Dynamic object segments collapse.
        self.assertEqual(
            key(url="http://app/items/1/view"),
            key(url="http://app/items/2/view"),
        )


if __name__ == "__main__":
    unittest.main()
