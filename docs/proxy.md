# Outbound proxies

Cynative honors the standard proxy variables for every connection a connector
makes: the requests the model issues through `http_request`, the startup
probes, the Kubernetes ClusterRole fetches, credential discovery and refresh,
and the authorization-data downloads (IAM policy documents, permission
catalogs, OpenAPI descriptions). One policy is read when the process starts and
every connector transport consults it; the policy itself routes a `NO_PROXY`
match direct, and the traffic that never consults it is listed in the routing
table below. Nothing the model sends can change it.

## Variables

| Variable | Meaning |
|---|---|
| `https_proxy`, `HTTPS_PROXY` | proxy for `https://` targets, which is every connector request |
| `http_proxy`, `HTTP_PROXY` | proxy for `http://` targets; cynative itself issues none, some SDK metadata probes do |
| `no_proxy`, `NO_PROXY` | comma-separated list of targets that bypass the proxy |

The lower-case spelling wins when both are set and non-empty, the order
`curl` and Go's `x/net` use. Go's standard library reads the upper-case
spelling first, and an SDK helper that builds its own client, such as MSAL's
optional regional-authority autodetection (`AZURE_REGIONAL_AUTHORITY_NAME`),
follows that reading. Set both spellings to the same value so the two cannot
disagree. A proxy value is one of:

```
http://proxy.corp:3128
http://user:password@proxy.corp:3128
socks5://proxy.corp:1080
socks5h://proxy.corp:1080
proxy.corp:3128            # no scheme means http
```

Both SOCKS spellings hand the unresolved destination name to the proxy; Go
never resolves the target locally for either. Their handshake carries a
username of 1 to 255 bytes and a password of at most 255 bytes, so a SOCKS
value with credentials outside that range is rejected at startup rather than
failing every dial. An `https://` proxy (TLS to the
proxy itself) is rejected at startup: Go would reuse the connector's TLS
settings (a cluster's private CA, an mTLS client certificate, a
`tls-server-name`) for the proxy hop, and no documentation makes that safe.
The startup error names the variable and the fault and never prints the value.

`NO_PROXY` entries: `*` (everything direct), an IP or CIDR (matched against a
request whose host is an IP literal only, never against what a name resolves
to), a host name (matches the name and its subdomains), a name with a leading
dot (subdomains only), and `host:port`. `localhost` in lower case and loopback
literals are never proxied. Trailing dots are significant on both sides: an
entry `api.example.com` does not match a request for `api.example.com.`. A
value with a control character in it is rejected at startup.

## What crosses the proxy

| Traffic | Routed by the policy |
|---|---|
| `http_request` calls the model makes | yes, one route per request |
| GitHub and GitLab token probes at startup, OpenAPI description downloads | yes |
| EKS, GKE, AKS and self-managed Kubernetes ClusterRole fetches | yes |
| AWS SDK calls (STS, IAM, EKS, `AssumeRole`), the IAM policy document, the service reference, IAM dataset and API model archive downloads | yes |
| Google ADC discovery and token refresh, the IAM roles service, the GKE service, the Discovery catalog, the tokeninfo probe | yes |
| Azure credential chain (environment, workload identity, managed identity), ARM role definitions, managed clusters, the ARM catalog | yes |
| Google Compute Engine metadata client (`169.254.169.254`, or the `GCE_METADATA_HOST` override) | no, the SDK's metadata client never uses a proxy |
| `gh`, `glab`, `az`, `azd`, `pwsh` helper processes, an AWS `credential_process`, a Google executable-sourced credential | no, each is a separate process that inherits the environment and decides for itself |
| The model (LLM) connection | no, see below |

Instance metadata services sit on a link-local address that answers for the
host that asks, so a request sent through a proxy on another machine reaches
that machine's metadata or nothing; the vendors' guidance lists them in
`NO_PROXY` for that reason. On EC2 or Azure hosts add the metadata address:

```sh
export HTTPS_PROXY=http://proxy.corp:3128
export NO_PROXY=169.254.169.254,10.0.0.0/8,.corp.example
```

## Trust boundary

A direct connection, `NO_PROXY` matches included, keeps every check cynative
performs today: the host is pinned to the connector, the action is authorized,
the credential is attached only after both, and the resolved IP address is
verified before the connection is made.

A proxied connection keeps the host pin, the action authorization and the
credential injection, but the connection itself goes only to the proxy the
operator named. Cynative never resolves the destination and never verifies its
address; both are delegated to the proxy. That is the trust boundary change:

- The proxy sees the authority of every connection (`CONNECT host:port`).
- A plain CONNECT proxy cannot read the request inside the TLS tunnel; the
  origin certificate is verified against the connector's trust settings exactly
  as on a direct connection.
- An intercepting proxy, one whose certificate the trust settings accept, can
  read every credential cynative sends and rewrite every response. That
  includes the authorization data the client-side gate is built from: a
  rewritten ClusterRole, IAM policy or permission catalog widens what the
  gate allows. Only route cynative through a proxy you would trust with the
  credentials themselves.
- A proxy that refuses, resets or times out fails the request. Cynative never
  retries directly.

Proxy credentials in the URL are sent to the proxy as HTTP Basic (or SOCKS
authentication) over the plaintext proxy hop. Cynative never prints them.
Credentials echoed back in error text are scrubbed before the text reaches the
model, the inventory or the audit log: the Basic token and the `user:password`
pair always, the username and the password on their own when they are at
least four bytes long (a shorter part alone would match ordinary words), so
use longer ones. A very short pair is still replaced wherever it occurs, so a
one-letter username such as `s` also blanks the `s:` inside every `https:` in
an error message; that is the cost of never letting the pair through. Cynative does not
scan response bodies for the proxy credential: only the proxy itself could
write it there, and an intercepting proxy already sees every credential in
transit.

## Certificate trust

Cynative verifies the origin certificate with the operating system's root
store plus the connector's own CA when it has one (the cluster CA from a
kubeconfig or the cloud API, `connectors.gitlab.ca_cert`). A TLS-intercepting
corporate proxy therefore works once its CA is in the OS store. On Linux, and
since Go 1.27 on macOS and Windows as well, `SSL_CERT_FILE` and `SSL_CERT_DIR`
replace the platform store rather than extend it, so a bundle named there must
contain the public roots too. `GODEBUG=x509sslcertoverrideplatform=0` restores
the earlier macOS and Windows behaviour, where the platform verifier ignores
those two variables. `AWS_CA_BUNDLE` and a profile's `ca_bundle` cover the AWS
SDK's own control calls in the research CLI and under `cynative mcp`, except
the container credential endpoint, which keeps the system roots (see the
[AWS connector](connectors/aws.md)). They do not reach the guarded transport,
so `SSL_CERT_FILE` remains the way to trust a proxy CA for the other calls. No
cynative option adds a proxy CA; the existing mechanisms cover the cases.

## Startup and audit

When a proxy is configured the connector inventory starts with one line:

```
  ~ egress      https_proxy http://proxy.corp:3128 · no_proxy 10.0.0.0/8,169.254.169.254
```

Every audited `http_request` result carries `route: "proxy"` or
`route: "direct"`, the route that was selected for it, whether or not the
connection then succeeded. A request denied before route selection (host,
action or credential rejection) carries no `route`.

An unusable setting stops the run before any connector registers:

```
  ✗ egress      HTTPS_PROXY: unsupported scheme "https"; use http://, socks5:// or socks5h://
```

## Local testing with an intercepting proxy

The same mechanism drives a connector against fixture responses without a
real backend. The recipe below uses mitmproxy in regular mode with an addon
that answers requests itself; cynative's own hermetic suite
(`test/proxy.smoke.test.sh`) does the same with a stdlib Python proxy.

1. Start the proxy with an addon that answers the endpoints you need:

   ```python
   # fixtures.py: answer the two endpoints a namespace listing needs and refuse
   # everything else, so an unscripted request fails loudly instead of leaving
   # the machine. The kubernetes connector fetches the ClusterRole at
   # registration, before any model request.
   from mitmproxy import http

   JSON = {"Content-Type": "application/json"}
   ROLE = b'{"kind":"ClusterRole","rules":[{"apiGroups":[""],"resources":["namespaces"],"verbs":["get","list"]}]}'
   NAMESPACES = b'{"kind":"NamespaceList","items":[{"metadata":{"name":"fixture"}}]}'

   def request(flow: http.HTTPFlow) -> None:
       if flow.request.host != "kube.example.test":
           flow.response = http.Response.make(403, b"unexpected host", JSON)
       elif flow.request.path == "/apis/rbac.authorization.k8s.io/v1/clusterroles/view":
           flow.response = http.Response.make(200, ROLE, JSON)
       elif flow.request.path == "/api/v1/namespaces":
           flow.response = http.Response.make(200, NAMESPACES, JSON)
       else:
           flow.response = http.Response.make(403, b"unscripted request", JSON)
   ```

   ```sh
   mitmdump --listen-port 8080 --set connection_strategy=lazy --set upstream_cert=false -s fixtures.py
   ```

   The two settings keep mitmproxy from connecting to the fixture host, which
   does not exist, before it serves the scripted response, and from fetching a
   certificate from it.

2. Point the connector's trust at the proxy's CA. For the kubernetes connector
   put `~/.mitmproxy/mitmproxy-ca-cert.pem` into the kubeconfig's
   `certificate-authority-data`; for a connector that uses the system store,
   export `SSL_CERT_FILE` with a bundle that holds the public roots plus that
   certificate.

3. Run cynative in an isolated environment with fake credentials, so no real
   credential can reach the proxy and no real backend is contacted:

   ```sh
   cynative_bin="$(command -v cynative)"   # env -i drops PATH, so resolve it first
   env -i HOME="$(mktemp -d)" PATH=/usr/bin:/bin \
     KUBECONFIG=./fixture-kubeconfig \
     HTTPS_PROXY=http://127.0.0.1:8080 \
     AWS_EC2_METADATA_DISABLED=true \
     CYNATIVE_LLM_PROVIDER=... CYNATIVE_LLM_MODEL=... \
     "$cynative_bin" doctor
   ```

   The empty home keeps the cloud SDKs from finding real credentials; the
   proxy sees every `https` connection the run attempts and refuses the ones
   you did not script. Keep `NO_PROXY` unset so nothing bypasses the proxy. On
   a cloud VM the Google metadata client always goes direct: it never uses a
   proxy. The Azure managed-identity probe is plain `http` and follows
   `HTTP_PROXY` when that is set; this recipe sets only `HTTPS_PROXY`, so the
   Azure probe goes direct here too. Point `GCE_METADATA_HOST` and
   `MSI_ENDPOINT` at a loopback port that answers 400, as
   `test/proxy.smoke.test.sh` does, or run the test off the cloud.

## The model connection

The LLM connection is configured separately and is not changed by this
policy. Bifrost, the embedded LLM client, does not read the proxy variables;
its own `proxy_config` block (`type: http`, `socks5` or `environment`) governs
the model connection, and the Bedrock provider's client follows the proxy
variables through Go's default behavior. So do the token requests Bifrost
makes on its own when no `proxy_config` is set: the Vertex, Azure and
Databricks credential exchanges and the `llm.oauth` mint read `HTTPS_PROXY`
and `NO_PROXY` through Bifrost's own parser, so cynative's startup checks on
those variables do not apply to them, and the chat request itself still goes
direct. The Anthropic workload identity exchange is the exception: it uses
the chat request's client settings, so it follows `proxy_config` and goes
direct without one. That path resolves them through the
copy of `httpproxy` vendored into Go's standard library, which reads the
upper-case spelling first, so two spellings carrying different values can send
the model connection and the connectors to different proxies; set both to the
same value, as under Variables above. See `docs/providers/README.md`.
