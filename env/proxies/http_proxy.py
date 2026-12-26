#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DHSA HTTP Capture Proxy (replaces Windows Fiddler).

Runs on 127.0.0.1:8888 (configurable), forwards HTTP requests to local web apps,
and records:
  1. Fiddler-compatible `<id>-request` and `<id>-response` files in `--out-dir`
  2. Structured JSONL log (`--jsonl`) with millisecond start/end timestamps,
     method, url, cookies, params, status_code, and response length.
"""

import argparse
import http.client
import json
import os
import threading
import zlib
from datetime import datetime
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

PREVIEW_LIMIT = 64 * 1024


def _params(text):
    return {k: v[0] if len(v) == 1 else v for k, v in parse_qs(text, keep_blank_values=True).items()}


def request_fields(parsed, content_type, body):
    raw = body.decode("utf-8", "replace")
    query = _params(parsed.query)
    form, obj = {}, {}
    mime = content_type.partition(";")[0].strip().lower()
    if mime == "application/x-www-form-urlencoded":
        form = _params(raw)
    elif mime == "multipart/form-data":
        message = BytesParser(policy=policy.default).parsebytes(
            b"Content-Type: " + content_type.encode("latin1") + b"\r\n\r\n" + body
        )
        for part in message.iter_parts():
            name = part.get_param("name", header="content-disposition")
            if name and part.get_filename() is None and not part.is_multipart():
                form.setdefault(name, []).append(
                    part.get_payload(decode=True).decode("utf-8", "replace")
                )
        form = {k: v[0] if len(v) == 1 else v for k, v in form.items()}
    elif mime == "application/json" or mime.endswith("+json"):
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError):
            obj = None
    return dict(
        query_params=query,
        form_params=form,
        json_params=obj,
        post_body_raw=raw,
        request_content_type=content_type,
        path_segments=[unquote(s) for s in parsed.path.split("/") if s],
        params={**query, **form},
    )


def response_fields(status, headers, body):
    fields = {k.lower(): v for k, v in headers}
    content_type = fields.get("content-type", "")
    mime = content_type.partition(";")[0].strip().lower()
    text = (
        mime.startswith("text/")
        or (not mime.startswith("image/") and mime.endswith(("+json", "+xml")))
        or mime
        in {
            "application/json",
            "application/xml",
            "application/javascript",
            "application/xhtml+xml",
            "application/x-www-form-urlencoded",
        }
    )
    preview, truncated, error = None, False, None
    if text:
        encoding = fields.get("content-encoding", "identity").lower()
        try:
            if encoding in ("gzip", "deflate"):
                decoder = zlib.decompressobj(31 if encoding == "gzip" else 15)
                decoded = decoder.decompress(body, PREVIEW_LIMIT + 1)
            elif encoding == "br":
                import brotli

                decoded = brotli.decompress(body)
            elif encoding in ("identity", ""):
                decoded = body
            else:
                raise ValueError("unsupported content encoding")
            truncated = len(decoded) > PREVIEW_LIMIT
            preview = decoded[:PREVIEW_LIMIT].decode("utf-8", "replace")
        except Exception as exc:
            error = str(exc)  # preserve the original bytes even on decoding failure
    out = dict(
        response_length=len(body),
        content_type=content_type,
        is_binary=not text,
        location=fields.get("location") if 300 <= status < 400 else None,
        response_text_preview=preview,
        preview_truncated=truncated,
        preview_error=error,
    )
    gt_pid = fields.get("x-dhsa-gt-pid")
    if gt_pid and gt_pid.strip().isdigit():
        out["_gt_worker_pid"] = int(gt_pid.strip())
    return out


def now_ms():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


class CaptureState:
    def __init__(self, out_dir, jsonl_path):
        self.out_dir = out_dir
        self.jsonl_path = jsonl_path
        self.lock = threading.Lock()
        os.makedirs(out_dir, exist_ok=True)
        # Resume existing captures. Reopening JSONL per append also supports
        # rotation by rename between benchmark runs without a control endpoint.
        self.counter = max(
            (
                int(name.split("-")[0])
                for name in os.listdir(out_dir)
                if name.endswith(("-request", "-response")) and name.split("-")[0].isdigit()
            ),
            default=0,
        )
        if jsonl_path:
            os.makedirs(os.path.dirname(os.path.abspath(jsonl_path)), exist_ok=True)

    def next_id(self):
        with self.lock:
            self.counter += 1
            return self.counter

    def save_pair(self, req_id, raw_req, raw_resp, event):
        req_file = os.path.join(self.out_dir, f"{req_id:05d}-request")
        resp_file = os.path.join(self.out_dir, f"{req_id:05d}-response")
        event["response_body_file"] = os.path.abspath(resp_file)
        with open(req_file, "wb") as f:
            f.write(raw_req)
        with open(resp_file, "wb") as f:
            f.write(raw_resp)
        if self.jsonl_path:
            with self.lock:
                with open(self.jsonl_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(event, ensure_ascii=False) + "\n")


def make_handler(state):
    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _handle_all(self):
            req_start = now_ms()
            req_id = state.next_id()
            parsed = urlsplit(self.path)
            host = parsed.hostname
            port = parsed.port or 80
            if not host:
                host_hdr = self.headers.get("Host", "127.0.0.1")
                if ":" in host_hdr:
                    host, p = host_hdr.rsplit(":", 1)
                    port = int(p)
                else:
                    host = host_hdr
            target_path = parsed.path or "/"
            if parsed.query:
                target_path += "?" + parsed.query

            content_len = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(content_len) if content_len > 0 else b""

            fwd_headers = {}
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in ("proxy-connection", "connection", "keep-alive", "transfer-encoding"):
                    continue
                fwd_headers[k] = v
            fwd_headers["Connection"] = "close"

            raw_req_head = f"{self.command} {target_path} HTTP/1.1\r\n"
            for k, v in self.headers.items():
                raw_req_head += f"{k}: {v}\r\n"
            raw_req_head += "\r\n"
            raw_req = raw_req_head.encode("utf-8", errors="replace") + body

            conn = http.client.HTTPConnection(host, port, timeout=30)
            try:
                conn.request(self.command, target_path, body=body, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                status = resp.status
                reason = resp.reason
                resp_headers = resp.getheaders()
            except Exception as e:
                self.send_error(502, f"Proxy error: {e}")
                return
            finally:
                conn.close()

            req_end = now_ms()

            raw_resp_head = f"HTTP/1.1 {status} {reason}\r\n"
            # http.client has already removed chunk framing from the bytes.
            chunked = False
            for k, v in resp_headers:
                if k.lower() == "transfer-encoding" and "chunked" in v.lower():
                    chunked = True
                    continue
                raw_resp_head += f"{k}: {v}\r\n"
            if chunked and not any(k.lower() == "content-length" for k, v in resp_headers):
                raw_resp_head += f"Content-Length: {len(resp_body)}\r\n"
            raw_resp_head += "\r\n"
            raw_resp = raw_resp_head.encode("utf-8", errors="replace") + resp_body

            event = {
                "req_id": req_id,
                "method": self.command,
                "url": self.path
                if self.path.startswith("http")
                else f"http://{host}:{port}{target_path}",
                "rel_path": target_path,
                "status_code": status,
                "request_start": req_start,
                "request_end": req_end,
                "cookie": self.headers.get("Cookie"),
            }
            try:
                event.update(request_fields(parsed, self.headers.get("Content-Type", ""), body))
                event.update(response_fields(status, resp_headers, resp_body))
                state.save_pair(req_id, raw_req, raw_resp, event)
            except (OSError, ValueError, RecursionError) as exc:
                print(f"[http_proxy] capture failed: {exc}", flush=True)

            self.send_response(status, reason)
            for k, v in resp_headers:
                if k.lower() in ("transfer-encoding", "connection", "keep-alive", "content-length"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if resp_body:
                self.wfile.write(resp_body)

        do_GET = _handle_all
        do_POST = _handle_all
        do_PUT = _handle_all
        do_DELETE = _handle_all
        do_PATCH = _handle_all
        do_HEAD = _handle_all
        do_OPTIONS = _handle_all

    return ProxyHandler


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="DHSA HTTP Capture Proxy")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--out-dir", default="/home/lhl/dhsa/env/logs/http_capture")
    parser.add_argument("--jsonl", default="/home/lhl/dhsa/env/logs/http_proxy.jsonl")
    args = parser.parse_args()

    state = CaptureState(args.out_dir, args.jsonl)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    print(f"[http_proxy] listening on {args.host}:{args.port}, saving to {args.out_dir}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
