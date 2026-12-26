import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from dhsa import live as live_module
from dhsa.live import (
    LiveTarget,
    LogCapture,
    _action_control_key,
    _action_signature,
    _attacker_identity_values,
    _attacker_endpoint_response_values,
    _attacker_scoped_ids,
    _attacker_scoped_resources,
    _auto_form_specs,
    _auto_js_links,
    _auto_links,
    _auto_template_links,
    _benign_action_variant,
    _benign_control_variant,
    _bootstrap_only_sql,
    _clean_http,
    _direct_owner_row_values,
    _exempt_discovered_public,
    _crawl_links,
    _home_endpoint_key,
    _is_feedback_write_plan,
    _html_text_values,
    _identity_values_from_sql,
    _load_upload_files,
    _method_override_only,
    _method_spoof_delete,
    _missing_request_ids,
    _mutate_event,
    _pick_upload_file,
    _public_path_key,
    _record_owner_values,
    _resource_identifiers,
    _resource_refs,
    _scoped_has,
    _top_level_table,
    discover_public_surface,
    resolve_feedback_page,
)
from dhsa.pipeline import run_pipeline


class LiveMutationTests(unittest.TestCase):
    def test_path_mutation(self):
        event = {
            "url": "http://127.0.0.1:8087/system/user/resetPwd/104",
            "method": "GET",
            "path_segments": ["system", "user", "resetPwd", "104"],
        }
        changed = _mutate_event(event, ("path", "3", "103"))
        self.assertEqual(
            changed["url"], "http://127.0.0.1:8087/system/user/resetPwd/103"
        )
        self.assertEqual(changed["path_segments"][-1], "103")
        self.assertIn("104", event["url"])

    def test_path_mutation_preserves_trailing_slash(self):
        event = {
            "url": "http://127.0.0.1:8086/customers/2/",
            "method": "GET",
            "path_segments": ["customers", "2"],
        }
        changed = _mutate_event(event, ("path", "1", "1"))
        self.assertEqual(changed["url"], "http://127.0.0.1:8086/customers/1/")

    def test_query_mutation(self):
        event = {
            "url": "http://127.0.0.1:8085/?controller=TaskDuplicationController&action=move&task_id=1&project_id=1&dst_project_id=2",
            "method": "GET",
            "query_params": {
                "controller": "TaskDuplicationController",
                "action": "move",
                "task_id": "1",
                "project_id": "1",
                "dst_project_id": "2",
            },
            "params": {"dst_project_id": "2"},
        }
        changed = _mutate_event(event, ("query", "dst_project_id", "4"))
        self.assertIn("dst_project_id=4", changed["url"])
        self.assertIn("task_id=1", changed["url"])
        self.assertEqual(changed["query_params"]["dst_project_id"], "4")

    def test_form_and_json_mutations(self):
        form_event = {
            "url": "http://127.0.0.1:8087/system/user/list",
            "method": "POST",
            "form_params": {"pageNum": "1", "pageSize": "10"},
            "params": {"pageNum": "1", "pageSize": "10"},
        }
        changed_form = _mutate_event(form_event, ("form", "pageNum", "2"))
        self.assertEqual(changed_form["form_params"]["pageNum"], "2")

        json_event = {
            "url": "http://127.0.0.1:8087/api/x",
            "method": "POST",
            "json_params": {"owner": {"id": "1"}, "action": "read"},
        }
        changed_json = _mutate_event(json_event, ("json", "owner.id", "2"))
        self.assertEqual(changed_json["json_params"]["owner"]["id"], "2")
        self.assertEqual(changed_json["json_params"]["action"], "read")

    def test_crawl_links_only_plain_navigation(self):
        html = """
        <a href="/mailboxes">Mailboxes</a>
        <a href='/users/wizard'>Wizard</a>
        <a href="/mailbox/1">Object page</a>
        <a href="/search?q=x">Search</a>
        <a href="/logout">Logout</a>
        <a href="/users/edit/3">Edit</a>
        <a href="/css/app.css">CSS</a>
        <a href="https://other.example/x">External</a>
        """
        response = SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            text=html,
            url="http://target.test/",
            request=SimpleNamespace(url="http://target.test/"),
        )
        self.assertEqual(
            _crawl_links(response, "http://target.test"),
            ["http://target.test/mailboxes", "http://target.test/users/wizard"],
        )
        response.status_code = 403
        self.assertEqual(_crawl_links(response, "http://target.test"), [])

    def test_auto_links_and_form_extraction(self):
        html = """
        <a href="/app/page">Page</a>
        <a href="/app/item?id=7&action=view">Item</a>
        <a href="/static/app.css">CSS</a>
        <form method="post" action="/app/save">
          <input type="hidden" name="csrf" value="tok">
          <input type="text" name="title" value="">
          <select name="status"><option value="1">One</option><option value="2">Two</option></select>
          <input type="password" name="password">
        </form>
        <form method="post" action="/app/save2">
          <input type="hidden" name="csrf" value="tok">
          <input type="text" name="title">
        </form>
        """
        links = _auto_links(
            html, "http://target.test/app/", "http://target.test", "/app/"
        )
        self.assertIn("http://target.test/app/page", links)
        self.assertIn("http://target.test/app/item?id=7&action=view", links)
        self.assertFalse(any(".css" in link for link in links))
        forms = _auto_form_specs(
            html, "http://target.test/app/", "http://target.test", "/app/", "admin", 1
        )
        save_forms = [f for f in forms if f["url"].endswith("/app/save")]
        save2_forms = [f for f in forms if f["url"].endswith("/app/save2")]
        self.assertEqual({f["fields"]["status"] for f in save_forms}, {"1", "2"})
        self.assertTrue(all(f["fields"]["password"] == "DshaadminPass123!" for f in save_forms))
        self.assertEqual(len(save2_forms), 1)
        self.assertEqual(save2_forms[0]["fields"]["csrf"], "tok")
        self.assertTrue(save2_forms[0]["fields"]["title"].startswith("dsha_"))

    def test_auto_js_url_discovery_resolves_prefix_variables(self):
        script = """
        var ctx = "\\/";
        var prefix = ctx + "system/user";
        $.table.init({url: prefix + "/list"});
        var detail = prefix + "/view/{id}";
        $.get(ctx + "system/dept", function() {});
        """
        links, env = _auto_js_links(
            script, "http://target.test/system/user", "http://target.test", "/"
        )
        self.assertEqual(env.get("prefix"), "/system/user")
        self.assertIn("http://target.test/system/user/list", links)
        self.assertIn("http://target.test/system/user/view/1", links)
        self.assertIn("http://target.test/system/dept", links)

    def test_auto_form_variants_include_select_options(self):
        html = """
        <form method="post" action="/task/move">
          <input type="hidden" name="id" value="1">
          <select name="dst_project_id">
            <option value="1" selected>One</option>
            <option value="3">Three</option>
            <option value="4">Four</option>
          </select>
        </form>
        """
        forms = _auto_form_specs(
            html, "http://target.test/task", "http://target.test", "/", "alice", 1
        )
        values = {form["fields"]["dst_project_id"] for form in forms}
        self.assertEqual(values, {"1", "3", "4"})

    def test_auto_form_marks_default_variant_and_adds_post_twin(self):
        html = """
        <form method="get" action="">
          <select name="action"><option value="-1">-1</option><option value="edit">Edit</option></select>
          <input type="checkbox" name="post[]" value="1">
          <input type="submit" name="bulk-action" value="Apply">
        </form>
        <form method="get" action="">
          <input type="text" name="post_title" value="">
          <select name="_status"><option value="-1">No change</option><option value="draft">Draft</option></select>
          <input type="submit" name="bulk_edit" value="Update">
        </form>
        """
        specs = _auto_form_specs(
            html, "http://target.test/wp-admin/edit.php", "http://target.test", "/", "alice", 1
        )
        merged = [
            s for s in specs if s["fields"].get("action") == "edit" and s["fields"].get("bulk_edit")
        ]
        self.assertTrue(any(s["method"] == "GET" for s in merged))
        self.assertTrue(any(s["method"] == "POST" for s in merged))
        self.assertTrue(all(s.get("default") is False for s in merged))
        # The first variant of each form is the default one; option variants are not.
        self.assertTrue(any(s.get("default") is True for s in specs))

    def test_auto_form_reuses_select_options_across_actors(self):
        memory = {}
        admin_html = (
            '<form method="get" action="/edit.php"><select name="_status">'
            '<option value="publish">Published</option>'
            '<option value="draft">Draft</option></select></form>'
        )
        alice_html = (
            '<form method="get" action="/edit.php"><select name="_status">'
            '<option value="-1">No change</option>'
            '<option value="pending">Pending</option>'
            '<option value="draft">Draft</option></select></form>'
        )
        _auto_form_specs(
            admin_html,
            "http://target.test/wp-admin/edit.php",
            "http://target.test",
            "/",
            "admin",
            1,
            option_memory=memory,
        )
        specs = _auto_form_specs(
            alice_html,
            "http://target.test/wp-admin/edit.php",
            "http://target.test",
            "/",
            "alice",
            1,
            option_memory=memory,
        )
        statuses = {str(spec["fields"]["_status"]) for spec in specs}
        self.assertIn("publish", statuses)

    def test_auto_form_file_upload_uses_sample_file_and_ticks_checkbox(self):
        html = """
        <form method="post" enctype="multipart/form-data" action="">
          <input type="hidden" name="_token" value="tok">
          <input type="file" name="user_import_csv" accept=".csv,.xls,.xlsx,text/plain">
          <input type="checkbox" name="match_username" value="1">
          <input type="checkbox" name="match_email" value="1">
        </form>
        """
        specs = _auto_form_specs(
            html,
            "http://target.test/hardware/history",
            "http://target.test",
            "/",
            "admin",
            1,
            upload_files=_load_upload_files(),
        )
        self.assertTrue(specs)
        spec = specs[0]
        self.assertEqual(spec["method"], "POST")
        self.assertTrue(spec.get("files", {}).get("user_import_csv", "").endswith(".csv"))
        self.assertEqual(str(spec["fields"].get("match_username")), "1")
        self.assertEqual(str(spec["fields"].get("match_email")), "1")

    def test_pick_upload_file_matches_accept_and_field_hint(self):
        files = {
            ".csv": "/u/sample.csv",
            ".png": "/u/sample.png",
            ".zip": "/u/sample.zip",
            ".xml": "/u/sample.xml",
            ".txt": "/u/sample.txt",
        }
        self.assertEqual(_pick_upload_file("f", ".csv,.xls,text/plain", files), "/u/sample.csv")
        self.assertEqual(_pick_upload_file("f", "image/*,.csv", files), "/u/sample.png")
        self.assertEqual(_pick_upload_file("avatar", "image/png,image/jpeg", files), "/u/sample.png")
        self.assertEqual(_pick_upload_file("f", "application/zip", files), "/u/sample.zip")
        self.assertEqual(_pick_upload_file("f", "text/xml,application/xml", files), "/u/sample.xml")
        self.assertEqual(_pick_upload_file("logo", "", files), "/u/sample.png")
        self.assertIsNone(_pick_upload_file("f", "application/octet-stream", {}))

    def test_clean_http_drops_upload_helper_fields(self):
        record = {"url": "http://target.test/x", "_upload_files": {"f": "/u/sample.csv"}, "_spec": {}}
        cleaned = _clean_http(record)
        self.assertNotIn("_upload_files", cleaned)
        self.assertNotIn("_spec", cleaned)
        self.assertEqual(cleaned["url"], "http://target.test/x")

    def test_auto_template_links_expand_widget_json_placeholders(self):
        html = """
        <div class="js-select-dropdown-autocomplete" data-params='{"name":"project_id",
          "items":{"2":"Alice Archive Project","4":"Bob Staging Board"},
          "defaultValue":2,
          "replace":{"regex":"PROJECT_ID",
            "url":"\\/?controller=TaskDuplicationController&action=copy&task_id=1&dst_project_id=PROJECT_ID"}}'>
        </div>
        """
        links = _auto_template_links(
            html,
            [],
            "http://target.test/?controller=TaskDuplicationController&action=copy&task_id=1",
            "http://target.test",
            "/",
        )
        self.assertEqual(
            set(links),
            {
                "http://target.test/?controller=TaskDuplicationController&action=copy&task_id=1&dst_project_id=2",
                "http://target.test/?controller=TaskDuplicationController&action=copy&task_id=1&dst_project_id=4",
            },
        )

    def test_auto_template_links_expand_js_string_concat(self):
        html = "<div id='assets'></div>"
        script = (
            "function f(row) { return '<form action=\"http://target.test/account/request-asset/'"
            "+ row.id + '\" method=\"POST\"></form>'; }"
        )
        links = _auto_template_links(
            html,
            [script],
            "http://target.test/account/view-assets",
            "http://target.test",
            "/",
            {"1", "2"},
        )
        self.assertEqual(
            set(links),
            {
                "http://target.test/account/request-asset/1",
                "http://target.test/account/request-asset/2",
            },
        )

    def test_auto_template_links_resolve_js_identifiers_from_page(self):
        html = """
        <meta name="baseUrl" content="http://target.test/">
        <select class="js-data-ajax" data-endpoint="assets"></select>
        """
        script = (
            "var opts = {ajax: {url: baseUrl + 'api/v1/' + endpoint + '/selectlist'}};"
        )
        links = _auto_template_links(
            html,
            [script],
            "http://target.test/users/create",
            "http://target.test",
            "/",
            {"1"},
        )
        self.assertEqual(links, ["http://target.test/api/v1/assets/selectlist"])

    def test_auto_template_links_skip_destructive_targets(self):
        html = """
        <div data-params='{"items":{"2":"Two"},"replace":{"regex":"ITEM_ID",
          "url":"/admin/delete?item_id=ITEM_ID"}}'></div>
        """
        links = _auto_template_links(
            html, [], "http://target.test/admin", "http://target.test", "/"
        )
        self.assertEqual(links, [])

    def test_action_signature_uses_form_action_fields_only(self):
        record = {
            "url": "http://target.test/wp-admin/edit.php?action=ignored",
            "method": "POST",
            "query_params": {"action": "ignored"},
            "form_params": {
                "action": "edit",
                "action2": "-1",
                "bulk_edit": "Update",
                "_status": "publish",
                "_wpnonce": "abc",
                "post[]": "64",
            },
        }
        self.assertEqual(
            _action_signature(record),
            (
                ("_status", ("publish",)),
                ("action", ("edit",)),
                ("action2", ("-1",)),
                ("bulk_edit", ("Update",)),
            ),
        )
        self.assertEqual(_action_signature({"method": "GET", "query_params": {"action": "x"}}), ())

    def test_method_spoof_delete_detected_from_form_fields(self):
        self.assertTrue(_method_spoof_delete({"fields": {"_token": "t", "_method": "DELETE"}}))
        self.assertTrue(_method_spoof_delete({"fields": {"_method": "delete"}}))
        self.assertFalse(_method_spoof_delete({"fields": {"_token": "t", "_method": "PUT"}}))
        self.assertFalse(_method_spoof_delete({"fields": {"action": "delete", "id": "1"}}))
        self.assertFalse(_method_spoof_delete({"fields": {"method": "DELETE"}}))

    def test_owner_helpers_identify_attacker_owned_resources(self):
        self.assertEqual(
            _attacker_identity_values(
                {"name": "alice", "login": {"form": {"username": "alice", "password": "x"}}}
            ),
            {"alice"},
        )
        record = {
            "url": "http://target.test/?controller=BoardViewController&action=show&project_id=1",
            "sql_events": [
                {"result_rows": [{"id": "1", "owner_username": "Alice", "owner_id": "2"}]}
            ],
        }
        self.assertEqual(_resource_identifiers(record, {"action", "controller"}), {("project_id", "1")})
        self.assertEqual(_record_owner_values(record), {"alice", "2"})
        path_record = {"url": "http://target.test/hardware/5/edit", "sql_events": []}
        self.assertEqual(_resource_identifiers(path_record, {"action"}), {("path2", "5")})

    def test_identity_values_ignore_non_identity_login_fields(self):
        actor = {
            "name": "alice",
            "login": {
                "form": {
                    "log": "alice_wp",
                    "pwd": "secret",
                    "wp-submit": "Log In",
                    "redirect_to": "http://target.test/wp-admin/",
                    "testcookie": "1",
                }
            },
        }
        self.assertEqual(_attacker_identity_values(actor), {"alice", "alice_wp"})

    def test_identity_values_from_sql_expand_self_rows_only(self):
        events = [
            {
                "result_rows": [
                    {
                        "ID": "2",
                        "user_login": "alice_wp",
                        "user_email": "alice_wp@example.local",
                    }
                ]
            },
            {"result_rows": [{"id": "2", "email": "alice@x.local"}]},
            {"result_rows": [{"ID": "1", "user_login": "admin", "user_email": "admin@x.local"}]},
        ]
        expanded = _identity_values_from_sql(events, {"alice", "alice_wp"})
        self.assertIn("2", expanded)
        self.assertIn("alice_wp@example.local", expanded)
        self.assertIn("alice@x.local", expanded)
        self.assertNotIn("1", expanded)
        self.assertNotIn("admin@x.local", expanded)

    def test_identity_values_from_serialized_session(self):
        events = [
            {
                "result_rows": [
                    {
                        "data": 'csrf_key|s:64:"abc";user|a:24:{s:2:"id";i:2;s:8:"username";s:5:"alice";s:4:"name";s:5:"Alice";}'
                    }
                ]
            },
            {
                "result_rows": [
                    {
                        "data": 'user|a:24:{s:2:"id";i:1;s:8:"username";s:5:"admin";s:4:"name";s:5:"Admin";}'
                    }
                ]
            },
        ]
        expanded = _identity_values_from_sql(events, {"alice"})
        self.assertIn("2", expanded)
        self.assertNotIn("1", expanded)

    def test_attacker_scoped_ids_membership_and_owner(self):
        records = [
            {
                "sql_events": [
                    {
                        "sql": "SELECT `mailboxes`.`id` FROM mailboxes JOIN mailbox_user ON mailbox_user.mailbox_id = mailboxes.id WHERE `mailbox_user`.`user_id` = 2",
                        "result_rows": [{"id": "1"}],
                    }
                ]
            },
            {
                "sql_events": [
                    {
                        "sql": "SELECT projects.*, users.username AS owner_username FROM projects LEFT JOIN users ON users.id = projects.owner_id WHERE projects.id IN (2, 1)",
                        "result_rows": [
                            {"id": "1", "owner_id": "2", "owner_username": "alice"},
                            {"id": "2", "owner_id": "2", "owner_username": "alice"},
                        ],
                    }
                ]
            },
        ]
        self.assertEqual(
            _attacker_scoped_ids(records, {"alice", "alice@freescout.local", "2"}),
            {"1", "2"},
        )

    def test_public_path_and_home_keys_normalize_index_aliases(self):
        self.assertEqual(_public_path_key("http://t/app/index.php"), "/app/")
        self.assertEqual(_public_path_key("http://t/app/index.jsp"), "/app/")
        self.assertEqual(_public_path_key("http://t/app/"), "/app/")
        self.assertEqual(
            _home_endpoint_key("http://t/app/index.php"),
            _home_endpoint_key("http://t/app/"),
        )
        self.assertNotEqual(
            _home_endpoint_key("http://t/?controller=DashboardController&action=show"),
            _home_endpoint_key("http://t/?controller=TaskAjaxController&action=suggest"),
        )

    def test_benign_action_variant_filters_non_privileged_statuses(self):
        for value in ("-1", "draft", "pending", "0"):
            sig = (("_status", (value,)), ("action", ("edit",)))
            self.assertTrue(_benign_action_variant(sig), value)
        for value in ("publish", "future", "private"):
            sig = (("_status", (value,)), ("action", ("edit",)))
            self.assertFalse(_benign_action_variant(sig), value)
        self.assertFalse(_benign_action_variant((("action", ("edit",)),)))

    def test_auto_template_links_skip_zero_and_use_observed_ids(self):
        script = (
            'var x = {url: "http://target.test/models/" + modelid + "/custom_fields"};'
        )
        links = _auto_template_links(
            "",
            [script],
            "http://target.test/hardware/1/edit",
            "http://target.test",
            "/",
            {"0", "1"},
        )
        self.assertIn("http://target.test/models/1/custom_fields", links)
        self.assertNotIn("http://target.test/models/0/custom_fields", links)

    def test_discover_public_surface_follows_redirects_unescapes_and_aliases(self):
        base = "http://target.test"

        class _Resp:
            def __init__(self, status=200, body="", headers=None):
                self.status_code = status
                self.text = body
                self.headers = headers or {}

        pages = {
            base + "/": _Resp(302, "", {"Location": "/app/"}),
            base + "/app/": _Resp(
                200,
                '<a href="index.jsp">i</a>'
                '<a href="?action=display_month&amp;month=12">m</a>',
                {"Content-Type": "text/html"},
            ),
            base + "/app/index.jsp": _Resp(200, "<html></html>", {"Content-Type": "text/html"}),
        }

        class _Session:
            def __init__(self):
                self.proxies = {}
                self.headers = {}

            def get(self, url, allow_redirects=False, timeout=None):
                return pages.get(url, _Resp(404))

        original = live_module.requests.Session
        live_module.requests.Session = lambda: _Session()
        try:
            urls = discover_public_surface(
                {
                    "target": {"base_url": base},
                    "actors": [{"name": "u", "home": "/app/index.jsp"}],
                }
            )
        finally:
            live_module.requests.Session = original
        self.assertIn(base + "/app/", urls)
        self.assertIn(base + "/app/index.jsp", urls)
        self.assertIn(base + "/app/?action=display_month&month=12", urls)
        self.assertNotIn(base + "/", urls)

    def test_method_override_only_detects_modal_shell_records(self):
        self.assertTrue(
            _method_override_only(
                {"method": "POST", "form_params": {"_token": "t", "_method": "POST"}}
            )
        )
        self.assertTrue(
            _method_override_only(
                {"method": "POST", "form_params": {"_token": "t", "_method": "DELETE"}}
            )
        )
        self.assertFalse(
            _method_override_only(
                {"method": "POST", "form_params": {"_token": "t", "_method": "DELETE", "note": "x"}}
            )
        )
        self.assertFalse(_method_override_only({"method": "GET", "form_params": {}}))

    def test_live_config_delegates(self):
        with self.assertRaises(ValueError):
            run_pipeline({"name": "bad", "target": {}, "actors": [], "output_dir": "/tmp/x"})

    def test_auto_links_extracts_js_onclick_and_javascript_href(self):
        html = """
        <button onclick="window.location.href='/app/step2.php'">Next</button>
        <a href="javascript:window.open('/app/detail.php?id=3')">Open</a>
        """
        links = _auto_links(
            html, "http://target.test/app/index.php", "http://target.test", "/app/"
        )
        self.assertIn("http://target.test/app/step2.php", links)
        self.assertIn("http://target.test/app/detail.php?id=3", links)

    def test_log_capture_drain_respects_settle_s(self):
        with tempfile.TemporaryDirectory() as tmp:
            hlog = Path(tmp) / "http.jsonl"
            mlog = Path(tmp) / "mysql.jsonl"
            hlog.write_text("", encoding="utf-8")
            mlog.write_text("", encoding="utf-8")
            cap = LogCapture(hlog, mlog, idle_s=0.2, timeout_s=1.0, poll_s=0.005)
            mark = cap.mark()
            hlog.write_text(json.dumps({"req_id": 1, "method": "GET", "url": "http://t/"}) + "\n", encoding="utf-8")
            mlog.write_text(json.dumps({"sql_id": 1, "sql": "SELECT 1"}) + "\n", encoding="utf-8")
            h_rows, m_rows = cap.drain(mark, settle_s=0.02)
            self.assertEqual(len(h_rows), 1)
            self.assertEqual(len(m_rows), 1)

    def test_collect_follows_post_prg_redirect_and_parent_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            hlog = Path(tmp) / "http.jsonl"
            mlog = Path(tmp) / "mysql.jsonl"
            hlog.write_text("", encoding="utf-8")
            mlog.write_text("", encoding="utf-8")
            cfg = {
                "target": {
                    "base_url": "http://target.test",
                    "http_proxy": "http://127.0.0.1:8888",
                    "http_log": str(hlog),
                    "mysql_log": str(mlog),
                    "idle_ms": 1,
                    "crawl_idle_ms": 1,
                },
                "actors": [{"name": "admin", "role": "admin", "home": "/app/sub/list.php"}],
            }
            live = LiveTarget(cfg)
            visited_urls = []

            def fake_send_captured(session, sender, **kwargs):
                spec = sender.__defaults__[0]
                url = spec["path"]
                method = spec["method"]
                visited_urls.append((method, url))
                if url.endswith("/app/sub/list.php") and method == "GET":
                    body = '<form method="post" action="/app/sub/create.php"><input name="x" value="1"></form>'
                    resp = SimpleNamespace(status_code=200, headers={"Content-Type": "text/html"}, text=body, url=url)
                elif url.endswith("/app/sub/create.php") and method == "POST":
                    resp = SimpleNamespace(status_code=302, headers={"Location": "/app/sub/confirm.php"}, text="", url=url)
                else:
                    resp = SimpleNamespace(status_code=200, headers={"Content-Type": "text/html"}, text="<html>ok</html>", url=url)
                rec = {"method": method, "url": url, "status_code": resp.status_code, "sql_events": []}
                return rec, [], resp

            live.send_captured = fake_send_captured
            live.collect(cfg["actors"][0])
            urls = {u for _, u in visited_urls}
            self.assertIn("http://target.test/app/sub/confirm.php", urls)
            self.assertIn("http://target.test/app/sub/", urls)
            self.assertIn("http://target.test/app/", urls)


    def test_scoped_resources_are_kind_aware_and_ignore_reference_ids(self):
        records = [
            {
                "sql_events": [
                    {
                        "sql": "select * from `users` where `id` = 2",
                        "result_rows": [
                            {
                                "id": "2",
                                "username": "lowuser",
                                "location_id": "1",
                                "company_id": "1",
                            }
                        ],
                    }
                ]
            },
            {
                "sql_events": [
                    {
                        "sql": "select * from `mailbox_user` where `user_id` = 4",
                        "result_rows": [
                            {"id": "3", "mailbox_id": "1", "user_id": "4"}
                        ],
                    }
                ]
            },
            {
                "sql_events": [
                    {
                        "sql": "SELECT projects.* FROM projects LEFT JOIN users ON users.id = projects.owner_id",
                        "result_rows": [
                            {"id": "1", "owner_id": "2", "owner_username": "alice"}
                        ],
                    }
                ]
            },
            {
                "sql_events": [
                    {
                        "sql": (
                            "select `locations`.*, (select count(*) from `assets` "
                            "where `locations`.`id` = `assets`.`location_id`) as `users_count` "
                            "from `locations` where `locations`.`id` = 1"
                        ),
                        "result_rows": [{"id": "1", "name": "DshaLocationAlpha", "users_count": "2"}],
                    }
                ]
            },
        ]
        scoped = _attacker_scoped_resources(records, {"lowuser", "2", "4"})
        self.assertTrue(_scoped_has(scoped, "user", "2"))
        self.assertTrue(_scoped_has(scoped, "mailbox", "1"))
        self.assertTrue(_scoped_has(scoped, "project", "1"))
        self.assertFalse(_scoped_has(scoped, "location", "1"))
        self.assertFalse(_scoped_has(scoped, "company", "1"))
        self.assertNotIn("location", scoped)
        self.assertEqual(
            _resource_refs(
                {"url": "http://t/users/profile/1"},
                {"action", "controller", "mode"},
            ),
            {("profile", "1")},
        )
        self.assertEqual(
            _resource_refs(
                {"url": "http://t/locations/1/printassigned"},
                {"action", "controller", "mode"},
            ),
            {("location", "1")},
        )
        self.assertEqual(
            _resource_refs(
                {"url": "http://t/phpns/article.php?id=3"},
                {"action", "controller", "mode"},
            ),
            {("article", "3")},
        )
        self.assertEqual(
            _top_level_table(
                "select `locations`.*, (select count(*) from `assets`) as c from `locations`"
            ),
            "locations",
        )

    def test_action_control_key_prefers_varying_status_selector(self):
        benign = (
            ("_status", ("-1",)),
            ("post_status", ("all",)),
            ("comment_status", ("open",)),
            ("action", ("edit",)),
        )
        privileged = (
            ("_status", ("publish",)),
            ("post_status", ("all",)),
            ("comment_status", ("open",)),
            ("action", ("edit",)),
        )
        self.assertEqual(_action_control_key([benign, privileged]), "_status")
        self.assertTrue(_benign_control_variant("_status", dict(benign)["_status"]))
        self.assertFalse(_benign_control_variant("_status", dict(privileged)["_status"]))
        self.assertEqual(
            _action_control_key([(("action", ("edit",)),), (("action", ("delete",)),)]),
            "action",
        )

    def test_benign_control_variant_only_checks_varying_status_field(self):
        for value in ("-1", "pending", "draft", ""):
            self.assertTrue(_benign_control_variant("_status", (value,)))
        for value in ("publish", "future", "private"):
            self.assertFalse(_benign_control_variant("_status", (value,)))
        self.assertFalse(_benign_control_variant("action", ("edit",)))
        self.assertFalse(_benign_control_variant("_status", ()))

    def test_html_text_values_and_landing_page_sink(self):
        values = _html_text_values(
            '<a href="http://127.0.0.1:8081/WordPress/?page_id=2">Sample Page</a>'
            "<span>Morgan Manager</span>",
            "http://127.0.0.1:8081/WordPress/",
        )
        self.assertIn("Sample Page", values)
        self.assertIn("http://127.0.0.1:8081/WordPress/?page_id=2", values)
        self.assertIn("Morgan", values)
        self.assertIn("Manager", values)

        base = "http://target.test"

        class _Resp:
            def __init__(self, status=200, body="", headers=None):
                self.status_code = status
                self.text = body
                self.headers = headers or {}

        pages = {
            base + "/": _Resp(
                200,
                '<a href="/app/page">Sample Page</a>',
                {"Content-Type": "text/html"},
            ),
            base + "/app/page": _Resp(200, "<p>Deep Link</p>", {"Content-Type": "text/html"}),
        }

        class _Session:
            def __init__(self):
                self.proxies = {}
                self.headers = {}

            def get(self, url, allow_redirects=False, timeout=None):
                return pages.get(url, _Resp(404))

        original = live_module.requests.Session
        live_module.requests.Session = lambda: _Session()
        try:
            sink: set[str] = set()
            bodies: list[str] = []
            discover_public_surface(
                {
                    "target": {"base_url": base},
                    "actors": [{"name": "u", "home": "/app/"}],
                    "public_surface": {"depth": 1},
                },
                values_sink=sink,
                bodies_sink=bodies,
            )
        finally:
            live_module.requests.Session = original
        self.assertIn("Sample Page", sink)
        self.assertNotIn("Deep Link", sink)
        self.assertTrue(any("Sample Page" in body for body in bodies))

    def test_attacker_endpoint_response_values_skip_object_endpoints(self):
        records = {
            "alice": [
                {
                    "method": "GET",
                    "url": "http://t/search?q=alice&mode=conversations",
                    "status_code": 200,
                    "response_text_preview": "<div>Morgan Manager</div>",
                },
                {
                    "method": "GET",
                    "url": "http://t/users/profile/1",
                    "status_code": 200,
                    "response_text_preview": "<div>Admin Root</div>",
                },
            ]
        }
        special = {"action", "controller", "mode"}
        values = _attacker_endpoint_response_values(
            records,
            "alice",
            "GET",
            "http://t/search?q=admin&mode=conversations",
            special,
            "http://t",
        )
        self.assertIn("Morgan", values)
        self.assertIn("Manager", values)
        # A per-object endpoint keeps its own disclosure evidence.
        self.assertEqual(
            _attacker_endpoint_response_values(
                records,
                "alice",
                "GET",
                "http://t/users/profile/1",
                special,
                "http://t",
            ),
            set(),
        )

    def test_public_surface_key_ignores_data_query_values(self):
        from dhsa.oracle import _public_surface_key

        self.assertEqual(
            _public_surface_key(
                "http://t/phpcalendar/calendar.php?action=display_event&phpcid=1"
            ),
            _public_surface_key(
                "http://t/phpcalendar/calendar.php?action=display_event"
            ),
        )

    def test_bootstrap_only_sql_skips_repeated_home_reads(self):
        home_sql = "select * from users where username = 'alice'"
        bootstrap = {home_sql}
        read_only = {
            "sql_events": [{"sql": home_sql}, {"sql": "SELECT * FROM config"}]
        }
        self.assertTrue(
            _bootstrap_only_sql(
                read_only,
                {home_sql, "select * from config"},
                frozenset(),
            )
        )
        # A read the homepage bootstrap never issued is new observation.
        self.assertFalse(
            _bootstrap_only_sql(read_only, bootstrap, frozenset())
        )
        # Any write disqualifies the record.
        self.assertFalse(
            _bootstrap_only_sql(
                {"sql_events": [{"sql": home_sql}, {"sql": "UPDATE t SET x=1"}]},
                {home_sql},
                frozenset(),
            )
        )
        # No SQL at all is not a bootstrap-only GET.
        self.assertFalse(_bootstrap_only_sql({"sql_events": []}, bootstrap, frozenset()))

    def test_direct_owner_row_values_extract_attacker_rows_only(self):
        attack_record = {
            "sql_events": [
                {
                    "result_rows": [
                        {"id": 7, "username": "alice", "bio": "alice secret bio"},
                        {"id": 8, "username": "bob", "bio": "bob private bio"},
                    ]
                }
            ]
        }
        values = _direct_owner_row_values(attack_record, {"alice", "alice_wp"})
        self.assertIn("alice secret bio", values)
        self.assertIn("7", values)
        self.assertNotIn("bob private bio", values)
        self.assertEqual(_direct_owner_row_values(attack_record, set()), set())


class _FakeCursor:
    def __init__(self, existing):
        self.existing = existing
        self.queries = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params):
        self.queries.append((sql, params))

    def fetchone(self):
        return (1,) if str(self.queries[-1][1][0]) in self.existing else None


class _FakeConnection:
    def __init__(self, existing):
        self._cursor = _FakeCursor(existing)
        self.closed = False

    def cursor(self):
        return self._cursor

    def close(self):
        self.closed = True


class MissingRequestIdTests(unittest.TestCase):
    def _event(self):
        return {
            "url": "http://target.test/wp-admin/edit.php",
            "method": "POST",
            "form_params": {"post[]": "93", "post_status": "publish"},
            "sql_events": [
                {"sql": "SELECT * FROM wp_posts WHERE id = 93"},
                {"sql": "SELECT * FROM wp_posts WHERE post_status = 'publish'"},
            ],
        }

    def _run(self, existing):
        fake = _FakeConnection(existing)
        original = live_module._db_connection
        live_module._db_connection = lambda spec: fake
        try:
            missing = _missing_request_ids({"name": "db"}, self._event(), frozenset())
        finally:
            live_module._db_connection = original
        return missing, fake

    def test_absent_bound_identifier_is_reported(self):
        missing, fake = self._run(set())
        self.assertEqual(missing, [("wp_posts", "id", "93")])
        self.assertTrue(fake.closed)
        self.assertFalse(any("post_status" in sql for sql, _ in fake._cursor.queries))

    def test_existing_bound_identifier_is_not_reported(self):
        missing, _fake = self._run({"93"})
        self.assertEqual(missing, [])


class FeedbackResolverTests(unittest.TestCase):
    @staticmethod
    def _record(method, url, status=200, body="", location=None, content_type="text/html"):
        return {
            "method": method,
            "url": url,
            "status_code": status,
            "response_text_preview": body,
            "location": location,
            "content_type": content_type,
        }

    def test_write_plan_classification(self):
        self.assertTrue(
            _is_feedback_write_plan({"method": "POST", "mutated_url": "http://app/save"})
        )
        self.assertTrue(
            _is_feedback_write_plan(
                {"method": "GET", "mutated_url": "http://app/admin/delete.php?id=1"}
            )
        )
        self.assertTrue(
            _is_feedback_write_plan(
                {
                    "method": "GET",
                    "mutated_url": "http://app/index.php?action=event_delete&eid=1",
                }
            )
        )
        self.assertFalse(
            _is_feedback_write_plan(
                {"method": "GET", "mutated_url": "http://app/index.php?action=view"}
            )
        )
        self.assertFalse(
            _is_feedback_write_plan(
                {"method": "GET", "mutated_url": "http://app/admin/index.php"}
            )
        )

    def test_redirect_location_priority(self):
        plan = {
            "legit_record": self._record(
                "POST",
                "http://app/admin/save",
                302,
                location="../admin/list?page=1",
            ),
            "method": "POST",
            "mutated_url": "http://app/admin/save",
            "legit_actor": "admin",
        }
        url, source = resolve_feedback_page(
            plan, {"admin": [self._record("GET", "http://app/admin/index.php", 200, "<html></html>")]}, "http://app"
        )
        self.assertEqual(source, "redirect_location")
        self.assertEqual(url, "http://app/admin/list?page=1")

    def test_login_redirect_is_rejected_and_form_host_used(self):
        plan = {
            "legit_record": self._record(
                "POST", "http://app/admin/save", 302, location="/login"
            ),
            "method": "POST",
            "mutated_url": "http://app/admin/save",
            "legit_actor": "admin",
        }
        records = [
            self._record(
                "GET",
                "http://app/admin/edit.php",
                200,
                '<html><form method="post" action="/admin/save"></form></html>',
            )
        ]
        url, source = resolve_feedback_page(plan, {"admin": records}, "http://app")
        self.assertEqual(source, "form_host")
        self.assertEqual(url, "http://app/admin/edit.php")

    def test_link_host_and_nearest_module_fallback(self):
        plan = {
            "legit_record": self._record("POST", "http://app/admin/save", 200),
            "method": "POST",
            "mutated_url": "http://app/admin/save",
            "legit_actor": "admin",
        }
        link_records = [
            self._record(
                "GET", "http://app/admin/items.php", 200, '<a href="/admin/save">save</a>'
            )
        ]
        url, source = resolve_feedback_page(plan, {"admin": link_records}, "http://app")
        self.assertEqual(source, "form_host")
        self.assertEqual(url, "http://app/admin/items.php")

        fallback_records = [
            self._record("GET", "http://app/admin/login.php", 200, "<html>login</html>"),
            self._record("GET", "http://app/admin/missing.php", 404, "<html>404</html>"),
            self._record("GET", "http://app/other/index.php", 200, "<html>other</html>"),
            self._record("GET", "http://app/admin/index.php", 200, "<html>admin</html>"),
        ]
        url, source = resolve_feedback_page(plan, {"admin": fallback_records}, "http://app")
        self.assertEqual(source, "nearest_module")
        self.assertEqual(url, "http://app/admin/index.php")


class ExemptDiscoveredPublicTests(unittest.TestCase):
    def test_role_exclusive_without_public_resources_is_exempt(self):
        self.assertTrue(_exempt_discovered_public("role_exclusive", []))
        self.assertTrue(_exempt_discovered_public("role_exclusive", ()))

    def test_role_exclusive_with_public_resources_is_not_exempt(self):
        self.assertFalse(
            _exempt_discovered_public(
                "role_exclusive", ["http://app/admin/users.php"]
            )
        )

    def test_other_categories_are_not_exempt(self):
        for category in (
            "shared_route_replay",
            "observed_shared_resource",
            "parameter_constrained",
            None,
        ):
            with self.subTest(category=category):
                self.assertFalse(_exempt_discovered_public(category, []))


if __name__ == "__main__":
    unittest.main()
