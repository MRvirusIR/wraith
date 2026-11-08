"""Regression tests for input validation and malformed server responses.

Every case here used to raise an uncaught exception or return the wrong exit
code. They are pinned so the CLI stays safe to point at hostile servers.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

import json as _json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from wraith import __version__
from wraith.findings import Finding
from wraith.mcpclient import CLIENT_INFO, MCPClient, MCPError


def serve_stub(tools_result, always_cursor=False):
    """Run a throwaway MCP server that answers tools/list with tools_result."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            request = _json.loads(self.rfile.read(length) or b"{}")
            if request.get("method") == "tools/list":
                result = tools_result
                if always_cursor:
                    result = {"tools": [{"name": "t", "description": "d"}], "nextCursor": "more"}
                payload = {"jsonrpc": "2.0", "id": request.get("id"), "result": result}
            else:
                payload = {"jsonrpc": "2.0", "id": request.get("id"), "result": {
                    "protocolVersion": "2025-06-18",
                    "serverInfo": {"name": "stub", "version": "1"},
                    "capabilities": {},
                }}
            body = _json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}/mcp"


def cli(args, cwd=None, stdin=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env["NO_COLOR"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "wraith"] + args,
        input=stdin, capture_output=True, text=True, timeout=60,
        cwd=cwd or tempfile.mkdtemp(), env=env,
    )


class TransportRobustnessTests(unittest.TestCase):
    def test_invalid_url_raises_mcperror(self):
        client = MCPClient("not-a-url", timeout=1)
        with self.assertRaises(MCPError):
            client.initialize()

    def test_missing_host_raises_mcperror(self):
        client = MCPClient("http://", timeout=1)
        with self.assertRaises(MCPError):
            client.initialize()

    def test_batch_reply_is_unwrapped(self):
        body = json.dumps([
            {"jsonrpc": "2.0", "id": 1, "result": {"a": 1}},
            {"jsonrpc": "2.0", "id": 2, "result": {"a": 2}},
        ]).encode()
        picked = MCPClient._parse_body(body, "application/json", 2)
        self.assertEqual(picked["result"], {"a": 2})

    def test_batch_reply_without_matching_id(self):
        body = json.dumps([{"jsonrpc": "2.0", "id": 9, "result": {"a": 9}}]).encode()
        picked = MCPClient._parse_body(body, "application/json", 1)
        self.assertEqual(picked["result"], {"a": 9})

    def test_non_object_reply_is_rejected(self):
        for payload in (b'"hello"', b"42", b"[1, 2, 3]", b"null"):
            with self.assertRaises(MCPError):
                MCPClient._parse_body(payload, "application/json", 1)

    def test_sse_batch_reply_is_unwrapped(self):
        event = 'event: message\ndata: [{"jsonrpc":"2.0","id":3,"result":{"ok":true}}]\n\n'
        picked = MCPClient._parse_body(event.encode(), "text/event-stream", 3)
        self.assertEqual(picked["result"], {"ok": True})

    def test_non_json_body_is_rejected(self):
        with self.assertRaises(MCPError):
            MCPClient._parse_body(b"<html>nope</html>", "text/html", 1)


class CliValidationTests(unittest.TestCase):
    def test_probe_rejects_non_url(self):
        proc = cli(["probe", "not-a-url", "--i-own-this-target"])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr + proc.stdout)
        self.assertIn("http(s) URL", proc.stdout)

    def test_probe_rejects_url_without_scheme(self):
        proc = cli(["probe", "example.com/mcp", "--i-own-this-target"])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr + proc.stdout)

    def test_pin_rejects_non_url(self):
        proc = cli(["pin", "not-a-url", "--i-own-this-target"])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr + proc.stdout)

    def test_bad_header_is_a_usage_error(self):
        proc = cli(["probe", "http://127.0.0.1:1/mcp", "--i-own-this-target", "--header", "nocolon"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("bad --header value", proc.stderr)

    def test_analyze_reports_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('{"tools": [')
            proc = cli(["analyze", path])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr + proc.stdout)
        self.assertIn("invalid JSON", proc.stdout)

    def test_rules_accepts_common_flags(self):
        proc = cli(["rules", "--color", "never"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        quiet = cli(["rules", "--quiet"])
        self.assertEqual(quiet.returncode, 0, quiet.stderr)
        self.assertIn("hidden-instruction", quiet.stdout)
        self.assertNotIn(" ", quiet.stdout.split("\n")[0])


class ScopeValidationTests(unittest.TestCase):
    def test_empty_pattern_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = cli(["scope", "add", "  ", "--program", "acme",
                        "--file", os.path.join(tmp, "scope.json")], cwd=tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot be empty", proc.stdout)

    def test_pattern_is_trimmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope_file = os.path.join(tmp, "scope.json")
            proc = cli(["scope", "add", "  *.acme.test  ", "--program", "acme",
                        "--file", scope_file], cwd=tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout)
            with open(scope_file, encoding="utf-8") as handle:
                self.assertIn("*.acme.test", handle.read())
                self.assertNotIn("  *.acme.test", handle.read())

    def test_removing_unknown_program_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = cli(["scope", "remove", "ghost", "--file", os.path.join(tmp, "scope.json")], cwd=tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no such program", proc.stdout)


class DemoExitCodeTests(unittest.TestCase):
    def test_demo_fail_on_high_exits_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = cli(["demo", "--fail-on", "high", "--evidence-dir", tmp])
        self.assertEqual(proc.returncode, 1, proc.stderr)

    def test_demo_defaults_to_clean_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = cli(["demo", "--evidence-dir", tmp])
        self.assertEqual(proc.returncode, 0, proc.stderr)


class OutputRobustnessTests(unittest.TestCase):
    def test_unencodable_output_does_not_crash(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env["PYTHONIOENCODING"] = "ascii"
        proc = subprocess.run(
            [sys.executable, "-m", "wraith", "analyze", "examples/poisoned-tools.json"],
            capture_output=True, text=True, timeout=60,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), env=env,
        )
        self.assertNotIn("Traceback", proc.stderr + proc.stdout)
        self.assertIn(proc.returncode, (0, 1))

    def test_unwritable_evidence_dir_reports_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = os.path.join(tmp, "blocker")
            with open(blocker, "w", encoding="utf-8") as handle:
                handle.write("x")
            proc = cli(["demo", "--evidence-dir", blocker])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr + proc.stdout)
        self.assertIn("cannot write output", proc.stdout)

    def test_report_rejects_corrupt_findings(self):
        for payload in ('{"oops": 1}', '["a", "b"]', '[{"rule": "x"}]'):
            with tempfile.TemporaryDirectory() as tmp:
                with open(os.path.join(tmp, "findings.json"), "w", encoding="utf-8") as handle:
                    handle.write(payload)
                proc = cli(["report", tmp])
            self.assertEqual(proc.returncode, 2, payload)
            self.assertNotIn("Traceback", proc.stderr + proc.stdout)
            self.assertIn("malformed findings.json", proc.stdout)

    def test_analyze_tolerates_non_dict_tool_entries(self):
        payload = {"tools": [None, "string", 42, [], {"name": "ok"}]}
        proc = cli(["analyze", "-"], stdin=json.dumps(payload))
        self.assertNotIn("Traceback", proc.stderr + proc.stdout)
        self.assertIn(proc.returncode, (0, 1))

    def test_analyze_rejects_tools_object(self):
        proc = cli(["analyze", "-"], stdin=json.dumps({"tools": {"name": "x"}}))
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr + proc.stdout)


class ToolsListShapeTests(unittest.TestCase):
    def test_tools_not_a_list_is_rejected(self):
        for bad in (5, "tools", {"name": "x"}, True):
            httpd, url = serve_stub({"tools": bad})
            try:
                client = MCPClient(url, timeout=5)
                client.initialize()
                with self.assertRaises(MCPError) as ctx:
                    client.list_tools()
                self.assertIn("malformed tools/list", str(ctx.exception))
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_null_tools_is_treated_as_empty(self):
        httpd, url = serve_stub({"tools": None})
        try:
            client = MCPClient(url, timeout=5)
            client.initialize()
            self.assertEqual(client.list_tools(), [])
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_endless_pagination_is_stopped(self):
        httpd, url = serve_stub(None, always_cursor=True)
        try:
            client = MCPClient(url, timeout=5)
            client.initialize()
            with self.assertRaises(MCPError) as ctx:
                client.list_tools()
            self.assertIn("did not stop paginating", str(ctx.exception))
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_client_info_version_tracks_package(self):
        self.assertEqual(CLIENT_INFO["version"], __version__)


class FindingOrderTests(unittest.TestCase):
    def test_sort_key_survives_non_string_fields(self):
        findings = [
            Finding(rule="a", severity="high", title="t", target="x", detail="d", tool=["list"]),
            Finding(rule="a", severity="high", title="t", target="x", detail="d", tool="str"),
            Finding(rule="a", severity="high", title="t", target="x", detail="d", tool=None),
            Finding(rule="a", severity="high", title="t", target="x", detail="d", tool={"k": 1}),
        ]
        ordered = sorted(findings, key=lambda f: f.sort_key())
        self.assertEqual(len(ordered), 4)


class ServeProtocolTests(unittest.TestCase):
    def test_batch_request_gets_batch_reply(self):
        batch = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ]
        proc = cli(["serve"], stdin=json.dumps(batch) + "\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        replies = json.loads(proc.stdout.strip())
        self.assertIsInstance(replies, list)
        self.assertEqual([item["id"] for item in replies], [1, 2])

    def test_garbage_lines_are_skipped(self):
        stdin = "not json\n\n42\n" + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
        proc = cli(["serve"], stdin=stdin)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr + proc.stdout)
        replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["id"], 1)


if __name__ == "__main__":
    unittest.main()
