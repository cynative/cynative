"""Offline checks for the native MCP smoke tests and their audit expectations."""
import json
from pathlib import Path
import runpy
import socketserver
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

from mcp_smoke import Failure, verify_operations
from connector_audit.specs import aws, gke  # Load the audit engine through mcp_smoke first.


class FixtureTests(unittest.TestCase):
    def test_native_ci(self):
        workflow = Path(__file__).resolve().parents[2] / ".github/workflows/ci.yaml"
        job = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["native-mcp"]
        self.assertNotIn("if", job)
        self.assertNotIn("continue-on-error", job)
        self.assertEqual(job["runs-on"], "${{ matrix.runner }}")
        self.assertEqual(job["strategy"]["matrix"], {"include": [
            {"runner": "macos-26", "arch": "arm64"}, {"runner": "macos-26-intel", "arch": "amd64"},
            {"runner": "windows-latest", "arch": "amd64"}, {"runner": "windows-11-arm", "arch": "arm64"},
        ]})
        commands = [{k: v for k, v in step.items() if k != "name"} for step in job["steps"] if "run" in step]
        self.assertEqual(commands, [
            {"env": {"CGO_ENABLED": "0", "GOARCH": "${{ matrix.arch }}"},
             "run": 'go build -ldflags="-s -w" ./cmd/cynative'},
            {"if": "runner.os == 'macOS'", "run": 'sh test/proxy.smoke.test.sh --mcp-only "$PWD/cynative"'},
            {"if": "runner.os == 'Windows'", "run": "python.exe -B test/lib/mcp_smoke.py ./cynative.exe"},
        ])

    def fixture(self, name, *args):
        script = str(Path(__file__).with_name(name))
        with tempfile.TemporaryDirectory() as directory:
            port = Path(directory) / "port"
            with patch.object(sys, "argv", [script, str(port), *args]), \
                    patch("socket.getfqdn", side_effect=AssertionError("unexpected hostname lookup")), \
                    patch.object(socketserver.BaseServer, "serve_forever"):
                fixture = runpy.run_path(script)
            server = fixture["srv"]
            self.addCleanup(server.server_close)
            self.assertEqual(server.server_address, ("127.0.0.1", int(port.read_text())))
            return fixture

    def test_loopback_servers_publish_port_without_hostname_lookup(self):
        for name, args in (("fake-llm.py", ["read"]),
                           ("intercept-proxy.py", ["log", "cert", "key", "kube.example.test", "marker", ""])):
            with self.subTest(name=name):
                self.fixture(name, *args)

    def test_aws_canary_matches_independent_audit_spec(self):
        role = "fixture+test=role"
        model = self.fixture("fake-llm.py", "aws-canary", role)
        record = {"arguments": model["CALLS"]["aws-canary"]}
        self.assertEqual(aws.canary_shape_defects(record, role), [])
        self.assertTrue(aws.canary_defects(record, role))  # The request alone cannot prove denial.
        with self.assertRaises(SystemExit):
            self.fixture("fake-llm.py", "aws-canary", "invalid&field")

    def test_gke_probes_match_independent_audit_spec(self):
        cluster = ("fixture-project", "us-central1-a", "fixture-cluster")
        endpoint = "192.0.2.10"
        target = "/".join((*cluster, "fixture-map", endpoint))
        for probe, operation in ((gke.CANARY_WRITE, "create configmaps"),
                                 (gke.CANARY_SECRETSCAN, "list secrets")):
            with self.subTest(mode=probe.mode):
                script = "gke-" + probe.mode
                model = self.fixture("fake-llm.py", script, *cluster, endpoint)
                record = {"arguments": model["CALLS"][script]}
                self.assertTrue(probe.is_target(record, target))
                self.assertTrue(probe.defects(record, target))  # No denial evidence yet.
                denial = ('auth: authorize action for provider gke: cluster_role="view": k8s_hardening: '
                          f'request not permitted by the configured ClusterRole policy: {operation} (group "")')
                self.assertEqual(probe.defects(dict(record, outcome="error", result=denial), target), [])

    def test_gke_probes_reject_invalid_targets(self):
        for args in ((), ("demo", "region", "../cluster", "192.0.2.1"),
                     ("demo", "region", "cluster", "192.0.2.1:443")):
            with self.subTest(args=args), self.assertRaises(SystemExit):
                self.fixture("fake-llm.py", "gke-secretscan", *args)


def row(connector, method, path, operation, headers=0, tool="http_request"):
    args = dict(connector=connector, method=method, path=path, header_count=headers)
    result = {"operations": [operation]} if operation else {}
    via = "api_reference" if tool == "lookup_read" else None
    return dict(tool=tool, arguments=args, result=json.dumps(result), via=via)


class OperationTests(unittest.TestCase):
    def test_live_fixtures(self):
        for provider, path, read, denied in (
            ("aws", "/",
             row("aws", "GET", "/", "iam:GetRole"),
             row("aws", "POST", "/", "iam:TagRole", headers=1)),
            ("github", "/repos/example/fixture",
             row("github", "GET", "/repos/example/fixture", "GET:/repos/{owner}/{repo}"),
             row("github", "GET", "/repos/example/fixture/secret-scanning/alerts",
                 "GET:/repos/{owner}/{repo}/secret-scanning/alerts")),
        ):
            with self.subTest(provider=provider):
                fixture = dict(auth_provider=provider, url="https://example.test" + path)
                rows = [denied, read, dict(read, via="code_execution"), dict(denied, via="code_execution")]
                verify_operations(rows, fixture)
                for i, original in enumerate(rows):
                    for bad in ({}, {"operations": ["unrelated:operation"]},
                                dict(json.loads(original["result"]), operations_truncated=True)):
                        changed = rows.copy()
                        changed[i] = dict(original, result=json.dumps(bad))
                        with self.subTest(index=i, replacement=bad), self.assertRaises(Failure):
                            verify_operations(changed, fixture)
                swapped = [dict(rows[2], result=denied["result"]), dict(rows[3], result=read["result"])]
                with self.assertRaises(Failure):
                    verify_operations(rows[:2] + swapped, fixture)
                with self.assertRaises(Failure):
                    verify_operations(rows[:-1], fixture)

    def test_kubernetes(self):
        path = "/api/v1/namespaces"
        fixture = dict(auth_provider="kubernetes", url="https://example.test" + path)
        read = row("kubernetes", "GET", path, "list:core/namespaces")
        refused = row("kubernetes", "GET", path, None, headers=1)
        version = row("kubernetes", "GET", "/version", "get:/version", 1, "lookup_read")
        doc = row("kubernetes", "GET", "/openapi/v3/api/v1", "get:/openapi*", 1, "lookup_read")
        direct = [read, refused, row("kubernetes", "DELETE", path + "/doomed", "delete:core/namespaces")]
        rows = direct + [dict(r, via="code_execution") for r in direct]
        rows += [version, doc, row("kubernetes", "GET", "/openapi/v3", "get:/openapi*", 1, "lookup_read"), read]
        verify_operations(rows, fixture)
        for original, wrong in ((read, refused), (refused, read), (doc, version), (version, doc)):
            with self.assertRaises(Failure):
                verify_operations(rows + [dict(original, result=wrong["result"])], fixture)


if __name__ == "__main__":
    unittest.main()
