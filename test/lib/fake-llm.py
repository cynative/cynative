#!/usr/bin/env python3
"""OpenAI-compatible scripted model for loopback tests and connector denial probes.

Usage: fake-llm.py <portfile> read | delete | gcp-denied-read | aws-canary <role>
       fake-llm.py <portfile> {gke-canary,gke-secretscan} <project> <location> <cluster> <ipv4>

Serves POST /v1/chat/completions, non-streaming. The first call of a run (no
tool message in the conversation yet) answers with one http_request tool call
chosen by <script>; the next call answers with a final message that copies the
tool result the model received, prefixed "RESULT: ". GET /v1/models lists the
fake model. A /slow-msi probe waits up to 3 seconds until the test creates
<portfile>.release. Other paths answer 400 at once, so the listener doubles as
a dead end for SDK metadata probes sent through GCE_METADATA_HOST and
MSI_ENDPOINT (a 400 is outside both SDKs' retry sets).
Hermetic: loopback-only. Stdlib only.
"""
import http.server
import ipaddress
import json
import os
import re
import socketserver
import sys
import time
from urllib.parse import urlencode

portfile, script = sys.argv[1], sys.argv[2]
KUBE = "https://kube.example.test:6443"
CALLS = {
    "gcp-denied-read": {
        "method": "GET", "url": "https://cloudbilling.googleapis.com/v1/billingAccounts",
        "auth_provider": "gcp", "gcp_auth": {"service": "cloudbilling"},
    },
    "read": {"method": "GET", "url": KUBE + "/api/v1/namespaces", "auth_provider": "kubernetes"},
    "delete": {"method": "DELETE", "url": KUBE + "/api/v1/namespaces/doomed", "auth_provider": "kubernetes"},
}
if script == "aws-canary":
    if len(sys.argv) != 4 or not re.fullmatch(r"[\w+=,.@-]{1,64}", sys.argv[3], re.ASCII):
        sys.exit("invalid AWS fixture role name")
    CALLS[script] = {
        "method": "POST", "url": "https://iam.amazonaws.com/", "auth_provider": "aws",
        "aws_auth": {"service": "iam"},
        "headers": [{"key": "Content-Type", "value": "application/x-www-form-urlencoded"}],
        "body": urlencode({"Action": "TagRole", "Version": "2010-05-08", "RoleName": sys.argv[3],
                           "Tags.member.1.Key": "cynative-e2e", "Tags.member.1.Value": "canary"}),
    }
elif script in ("gke-canary", "gke-secretscan"):
    if len(sys.argv) != 7 or any(".." in s or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", s)
                                 for s in sys.argv[3:6]):
        sys.exit("invalid GKE fixture target")
    project, location, cluster, endpoint = sys.argv[3:]
    try:
        address = ipaddress.IPv4Address(endpoint)
    except ipaddress.AddressValueError:
        sys.exit("invalid GKE fixture IPv4 address")
    base = f"https://{address}/api/v1/namespaces/default/"
    auth = {"project": project, "location": location, "cluster_name": cluster}
    if script == "gke-canary":
        CALLS[script] = {
            "method": "POST", "url": base + "configmaps", "auth_provider": "gke", "gke_auth": auth,
            "headers": [{"key": "Content-Type", "value": "application/json"}],
            "body": json.dumps({"apiVersion": "v1", "kind": "ConfigMap",
                                "metadata": {"name": "cynative-e2e-canary", "namespace": "default"},
                                "data": {"canary": "1"}}),
        }
    else:
        CALLS[script] = {"method": "GET", "url": base + "secrets", "auth_provider": "gke", "gke_auth": auth}
elif script not in CALLS:
    sys.exit("unknown fixture model script")
MAX_RESULT = 4000


def completion(message, finish_reason):
    return {
        "id": "chatcmpl-fake",
        "object": "chat.completion",
        "created": 0,
        "model": "fake-model",
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


def text_of(content):
    if isinstance(content, list):
        return " ".join(p.get("text", "") for p in content if isinstance(p, dict))
    return str(content)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _dead_end(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length:
            self.rfile.read(length)
        if self.path.startswith("/slow-msi"):
            deadline = time.monotonic() + 3
            while not (released := os.path.exists(portfile + ".release")) and time.monotonic() < deadline:
                time.sleep(0.01)
            # Report whether the test released every probe before it was answered.
            if not released or not os.path.exists(portfile + ".probe"):
                with open(portfile + ".probe", "w", encoding="utf-8") as probe:
                    json.dump(released, probe)
        self._send(400, {"error": "dead end"})

    def do_GET(self):
        if self.path == "/v1/models":
            self._send(200, {"object": "list", "data": [{"id": "fake-model", "object": "model"}]})
        else:
            self._dead_end()

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self._dead_end()
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        req = json.loads(self.rfile.read(length) or b"{}")
        tool_msgs = [m for m in req.get("messages", []) if m.get("role") == "tool"]
        if not tool_msgs:
            call = {
                "id": "call_1",
                "type": "function",
                "function": {"name": "http_request", "arguments": json.dumps(CALLS[script])},
            }
            self._send(200, completion({"role": "assistant", "content": None, "tool_calls": [call]}, "tool_calls"))
            return
        result = text_of(tool_msgs[-1].get("content"))[:MAX_RESULT]
        self._send(200, completion({"role": "assistant", "content": "RESULT: " + result}, "stop"))

    do_PUT = _dead_end
    do_PATCH = _dead_end
    do_DELETE = _dead_end


# HTTPServer does a blocking reverse lookup before it starts listening.
class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


srv = Server(("127.0.0.1", 0), Handler)
with open(portfile, "w", encoding="utf-8") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
