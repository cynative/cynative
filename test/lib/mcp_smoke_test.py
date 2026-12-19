"""Offline checks for the fixture-specific MCP audit expectations."""
import json
import unittest

from mcp_smoke import Failure, verify_operations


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
