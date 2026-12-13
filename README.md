<p align="center">
  <a href="https://github.com/Gentleman-Programming/gentle-shell">
    <img src="https://raw.githubusercontent.com/Gentleman-Programming/gentle-shell/main/docs/assets/features/gentle-tower.png" width="880" alt="Gentle Tower running inside Gentle Shell">
  </a>
</p>

<h1 align="center">Gentle Tower Bridge</h1>

<p align="center">
  <strong>Security-first, read-only remote access to Gentle Tower.</strong><br>
  Pair trusted devices, inspect sessions, and stream bounded events without exposing Tower's internal capability token.
</p>

<p align="center">
  <a href="https://github.com/oniricosistemas/gentle-tower-bridge/actions/workflows/test.yml"><img src="https://github.com/oniricosistemas/gentle-tower-bridge/actions/workflows/test.yml/badge.svg" alt="Tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-F095C8?style=for-the-badge&labelColor=1A1218" alt="MIT license"></a>
  <a href="https://github.com/Gentleman-Programming/gentle-shell"><img src="https://img.shields.io/badge/Gentle%20Shell-extension-F095C8?style=for-the-badge&labelColor=1A1218" alt="Gentle Shell extension"></a>
  <img src="https://img.shields.io/badge/API-read--only-D7A0B8?style=for-the-badge&labelColor=1A1218" alt="Read-only API">
  <img src="https://img.shields.io/badge/network-VPN%20recommended-D7A0B8?style=for-the-badge&labelColor=1A1218" alt="VPN recommended network boundary">
  <img src="https://img.shields.io/badge/tests-node%3Atest-F095C8?style=for-the-badge&labelColor=1A1218" alt="Tested with the Node.js test runner">
</p>

<p align="center">
  <a href="https://github.com/Gentleman-Programming/gentle-ai">
    <img width="260" src="https://raw.githubusercontent.com/Gentleman-Programming/gentle-ai/main/docs/assets/brand/built-with-gentle-ai.png" alt="Built with Gentle-AI">
  </a>
</p>

> [!IMPORTANT]
> The recommended remote deployment is an explicitly configured **encrypted VPN**. An opt-in experimental mode can bind plain HTTP to one exact private RFC1918 LAN address, but it provides no TLS and exposes credentials and data to interception. Wildcard binds, router port-forwarding, and public Internet listeners remain unsupported.

## At a glance

| Capability | Status |
| --- | --- |
| Local one-time device pairing | ✅ Supported |
| Authenticated `GET /api/sessions` | ✅ Supported |
| Authenticated, revocable `GET /api/events` SSE | ✅ Supported |
| Capability-token containment | ✅ Enforced and tested |
| Full Tower browser UI and static assets | ⏳ Deferred |
| Remote actions, memory, and artifacts | ⏳ Deferred |
| Direct private-LAN HTTP | ⚠️ Experimental, insecure, explicit opt-in |
| Public Internet exposure | ❌ Unsupported |

The delivery is intentionally staged:

1. Private encrypted VPN access with a read-only remote surface; local checks remain loopback-only.
2. Explicit, separately authorized capabilities only after the read boundary is proven.
3. An outbound connector and Internet relay only after the local gateway is verified.

## Quick path

```bash
# Clone and verify
git clone https://github.com/oniricosistemas/gentle-tower-bridge.git
cd gentle-tower-bridge
npm test

# Load temporarily for one Pi invocation
pi -e "$PWD"
```

Inside Pi:

```text
/tower-bridge start
/tower-bridge status
/tower-bridge pair my-device
/tower-bridge devices
/tower-bridge revoke my-device
/tower-bridge stop
```

The default listener remains on loopback and an ephemeral port. Prefer the explicit VPN interface, authority, origin, and firewall configuration in [Staged VPN-only rollout and rollback](#staged-vpn-only-rollout-and-rollback). The separate [experimental insecure LAN mode](#experimental-insecure-lan-http) is an acknowledged exception, not a safe equivalent.

## Read this next

- [Current state](#current-state) — what the extension starts and how lifecycle cleanup works.
- [Installation and removal](#pi-installation-and-removal) — temporary and persistent Pi loading.
- [Installed Tower compatibility check](#opt-in-installed-tower-compatibility-check) — isolated, opt-in runtime proof.
- [Evidence levels and proof limits](#evidence-levels-and-proof-limits) — what each check does and does not prove.
- [Experimental insecure LAN HTTP](#experimental-insecure-lan-http) — exact opt-in, risks, and configuration.
- [Local device authentication](#local-device-authentication) — pairing, sessions, expiry, and revocation.
- [Read-only boundary](#read-only-boundary) — the exact admitted HTTP surface.
- [Gateway core](#standalone-gateway-core) — embedding and deployment configuration.
- [SSE contract](#sse-contract) — bounded streaming and cancellation behavior.
- [Security policy](SECURITY.md) — threat boundary, rollout gates, and rollback.

## Current state

The Pi extension starts a dedicated loopback-only Gentle Tower process, then an authenticated gateway with pairing exchange, sessions reads, and bounded read-only SSE. The default listener is loopback-only on an ephemeral port. An encrypted VPN remains the recommended remote deployment; a trusted embedding may instead acknowledge the experimental private-LAN HTTP mode described below. Browser UI and static proxying are off by default; only the explicit LAN UI flag can expose the dashboard subtree, fully interactively, over the same plain HTTP.

Loading the extension registers:

```text
/tower-bridge status
/tower-bridge start
/tower-bridge stop
/tower-bridge dashboard
/tower-bridge pair <device-id>
/tower-bridge devices
/tower-bridge revoke <device-id>
```

Running `/tower-bridge` without an argument is equivalent to `status`.

`start` executes:

```text
gentle-shell tower --no-open --json
```

The extension accepts only the `gentle-shell.tower/v1` announcement schema, an exact `127.0.0.1` host, a matching port, and a tokenized loopback URL. User-facing status messages never include the upstream Tower token.

The child process and gateway start only after the command is invoked. Concurrent starts share one attempt. Gateway creation/bind failure closes the gateway and rolls Tower back; notifications never expose internal errors. Start/status show only Tower and gateway bind addresses. `stop` closes gateway admission, aborts requests/streams and sockets, then stops Tower with `SIGTERM` and bounded `SIGKILL` fallback. Repeated stop is safe, and session shutdown awaits the same cleanup. Local pairing/device commands remain available while stopped. Stop/start preserves process-local DeviceAuth records; unloading the extension discards them.

`TowerProcess.subscribeInvalidation(listener)` synchronously emits only frozen empty `{}` records when its current child/target stops, exits or fails. It isolates exceptions and returns an idempotent unsubscribe; `maxListeners` defaults to 1,000. No URL or capability is present in events. Failed spawn (`error` then `close` without `exit`) clears ownership immediately without shutdown timeout waits and permits retry. Unexpected target loss immediately cancels gateway work but leaves the listener fail-closed for reads; an explicit later start can recover fresh authenticated requests, never resume old streams.

If `gentle-shell` is not available on `PATH`, set `GENTLE_SHELL_BIN` to the trusted launcher path before starting Pi.

## Pi installation and removal

Examples below use a trusted absolute checkout path. These are operator commands, not actions performed by the compatibility checker.

Temporary, for one Pi invocation (does not register a persistent install):

```bash
pi -e /absolute/path/bridge-tower
```

Exit that Pi invocation to unload it; `/tower-bridge stop` first is an explicit rollback. Session shutdown also awaits cleanup.

Persistent registration:

```bash
pi install /absolute/path/bridge-tower
```

**Persistent installation mutates Pi settings.** Start a fresh Pi session to load the registered extension. Remove the registration with:

```bash
pi remove /absolute/path/bridge-tower
```

Stop the bridge and exit any already-running Pi session as well: removal is not a command to stop an extension already loaded in another process. Keep the checkout until removal is complete. Neither install nor removal is performed by `check:installed`.

## Opt-in installed Tower compatibility check

Only after explicitly authorizing execution of a trusted launcher:

```bash
npm run check:installed -- --bin /absolute/path/to/gentle-shell
# Alternatively, with no arguments:
GENTLE_SHELL_BIN=/absolute/path/to/gentle-shell npm run check:installed
```

There is no default launcher or user-specific path. `--bin` takes precedence over the environment setting; unknown/extra arguments, relative paths, whitespace/control characters and non-normalized paths are rejected. The path must name an executable file. Use `node scripts/check-installed.mjs --bin /absolute/path/to/gentle-shell` to avoid npm's own command banner when capturing the checker's fixed output.

The checker executes exactly `tower --no-open --json` through `TowerProcess`, starts a loopback/ephemeral gateway, creates one in-memory synthetic device, exchanges its credential over HTTP, reads authenticated sessions JSON and the first complete data SSE event, then revokes, closes the listener, stops/awaits Tower and removes its temporary tree. It verifies listener refusal and child exit before reporting success. No response content is displayed. Exit 0 prints only `installed-check: pass`; nonzero prints only `installed-check: fail <stage>` to stderr. Stages are fixed: `configuration`, `isolation`, `startup`, `gateway`, `pairing`, `sessions`, `events`, `cleanup`.

A private OS temporary directory serves as the child's working directory and `HOME`. Separate directories hold `PI_CODING_AGENT_DIR`, `GENTLE_TOWER_HOME`, and `GENTLE_SHELL_CONFIG`. The child environment is built from scratch: those four variables, `PATH` (only the current Node executable directory, `/usr/bin`, `/bin`), `NO_UPDATE_NOTIFIER=1`, `DO_NOT_TRACK=1`, `CI=1`, `PI_OFFLINE=1`, `PI_SKIP_VERSION_CHECK=1`, and `PI_TELEMETRY=0`. It does not inherit credentials, proxy settings, Node options, or the caller's configuration. Wrapper-specific missing dependencies or ignored offline flags can make compatibility fail; this is not an OS sandbox or a network firewall. Execute only trusted launchers; isolation does not constrain malicious launcher behavior or descendants it detaches.

Startup, each HTTP operation including its body, and the first SSE event have five-second deadlines. A 20-second total deadline remains active through cleanup; cancellation still allows bounded gateway shutdown (five seconds), Tower's existing 500 ms TERM + 500 ms KILL escalation, and a 500 ms closed-port check. Temporary-tree removal awaits the OS filesystem (no guarantee against a hung kernel/filesystem). SIGINT/SIGTERM take the same cleanup path. Before deciding output, the CLI keeps both handlers installed across a bounded 10 ms timer-backed signal-settlement window and the following event-loop turn, so OS signals sent immediately after temporary-root removal still force `fail cleanup`. This minimal CLI-only grace does not change API behavior. Any abort or total-deadline expiry before return reports `installed-check: fail cleanup`, including cancellation during termination or temporary-tree removal. A nonzero numeric Tower exit code also reports cleanup failure; normal exit 0 and bounded TERM→KILL signal termination remain valid cleanup outcomes. Secrets stay in memory, never child argv/env, files, or diagnostics. The checker does not install the extension or run Pi and is **not** run by `npm test`; tests substitute only temporary synthetic launchers.

### Evidence levels and proof limits

- **Synthetic tests:** subprocess announcement, pairing/replay, authenticated and denied reads, route restrictions, revocation, restart and cleanup. These test repository integration, not the installed Tower distribution.
- **Opt-in installed check:** only when separately run and recorded, proves the configured launcher's announcement, isolated sessions JSON/data-SSE contract and cleanup through repository modules. A failure may be a wrapper/environment incompatibility, not a gateway vulnerability. No installed-launcher result is supplied by synthetic tests.
- **Isolated Pi extension-loading proof:** separate permission/execution required to demonstrate actual Pi discovery/loading and lifecycle. Neither unit tests nor the checker provide this proof; installation examples are not evidence of execution.
- **Actual VPN pilot:** separate operator acceptance required on real interfaces/devices/firewalls. Loopback success proves no VPN reachability, encryption, DNS/origin deployment, or second-device usability.

None of these checks establishes full Tower UI compatibility, all event variants, production hardening, or support for static assets, actions, memory, artifacts, or an Internet relay.

## Experimental insecure LAN HTTP

> [!CAUTION]
> **EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.**

This mode is only for an operator who explicitly accepts plain-HTTP risk on a controlled private network. A LAN is not inherently trusted: another device can passively capture traffic or actively manipulate local routing and DNS. Prefer an encrypted VPN or HTTPS reverse proxy whenever possible.

The installed extension accepts one all-or-nothing set of non-secret environment variables. Replace the example private address with the exact LAN interface of the operator host. For port `4124` and header-auth clients with no browser Origin:

```bash
GENTLE_TOWER_BRIDGE_INSECURE_LAN=1 \
GENTLE_TOWER_BRIDGE_BIND_HOST=192.168.1.10 \
GENTLE_TOWER_BRIDGE_PORT=4124 \
GENTLE_TOWER_BRIDGE_AUTHORITY=192.168.1.10:4124 \
GENTLE_TOWER_BRIDGE_ORIGINS= \
pi -e /absolute/path/gentle-tower-bridge
```

All five variables must be present together. `GENTLE_TOWER_BRIDGE_INSECURE_LAN` accepts only `1`; the port must be canonical decimal `1`–`65535`, excluding `80`; authority must exactly equal `<bind host>:<port>`. Empty `GENTLE_TOWER_BRIDGE_ORIGINS` explicitly selects header-auth clients. For a browser client, provide comma-separated exact HTTP(S) origins with no spaces. Invalid or partial configuration prevents the extension from loading and reports only a fixed generic configuration error.

### Dashboard UI over LAN (opt-in)

By default the gateway stays API-only even in LAN mode. To open the Gentle Tower dashboard — the HTML view with floors and rooms that `/gentle:tower` generates — from another device, add `GENTLE_TOWER_BRIDGE_UI=1` to the same all-or-nothing set:

```bash
GENTLE_TOWER_BRIDGE_INSECURE_LAN=1 \
GENTLE_TOWER_BRIDGE_BIND_HOST=192.168.1.10 \
GENTLE_TOWER_BRIDGE_PORT=4124 \
GENTLE_TOWER_BRIDGE_AUTHORITY=192.168.1.10:4124 \
GENTLE_TOWER_BRIDGE_ORIGINS= \
GENTLE_TOWER_BRIDGE_UI=1 \
pi -e /absolute/path/gentle-tower-bridge
```

1. Run `/tower-bridge start` in the interactive Pi session on the host.
2. Run `/tower-bridge dashboard` in that same session. It displays the managed Tower's current LAN link in the local editor, not in a status notification. Copy it privately, then close the editor. Do not run `/gentle:tower` to get this link: it can open a separate loopback dashboard.
3. Open the link from the notebook. After restarting Tower, repeat step 2 for the new link.

**Treat the link as a credential:** it grants dashboard access, including interactive controls. The link and all traffic use plain HTTP and can be intercepted, replayed, or modified on the LAN. Do not paste the link in chat or logs. Never expose this port to the Internet. The command does not display a link if UI mode is off, Tower or the listener is stopped, or the interactive editor is unavailable.

Trusted embedders can supply the equivalent object directly:

```js
gatewayOptions: {
  bindHost: "192.168.1.10",
  port: 4124,
  allowInsecureLanBind: true,
  authority: "192.168.1.10:4124",
  origins: [],
  serveTowerUi: true, // optional; adds the dashboard subtree above, API-only stays the default
}
```

The acknowledgement is distinct from `allowVpnBind` and the two flags cannot be combined. Only canonical IPv4 literals in `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16` are accepted. Loopback, wildcard, IPv6, mapped IPv6, link-local, CGNAT, multicast, public, hostname, CIDR, abbreviated, octal-like, and noncanonical addresses are rejected. This validates the configured address, not network ownership or safety.

Use a host firewall allowlist, one disposable device, short-lived acceptance windows, private pairing delivery, and immediate local revocation. Start (success or failure), running-status, and every command issued while the LAN listener is active repeat the fixed interception warning. No interface, authority, origin, or port is auto-detected.

## Staged VPN-only rollout and rollback

1. Keep the default loopback configuration while running synthetic tests. Obtain explicit permission before executing the installed check; record only pass/fixed stage, date and operator-selected version metadata, never bodies or secrets. Separately gate isolated Pi loading before a remote pilot.
2. The operator approves a specific VPN interface IP, port, exact Host authority and exact origins (or explicitly empty list for header-auth clients). Configure them in a trusted embedding via `gatewayOptions` below; the stock command does not infer VPN configuration. Verify an encrypted VPN and firewall allowlist restricted to the chosen test devices. No wildcard bind, insecure-LAN option, router port-forwarding or public Internet listener belongs in this VPN acceptance path.
3. Use one disposable device and short, operator-controlled acceptance window. Deliver a single-use credential privately; use header-auth HTTP clients for **sessions/events only**. Verify unauthorized requests and pairing replay fail, allowed reads work, and action/static requests fail. Do not collect request/response bodies or authentication headers in logs.
4. Revoke the device locally and verify its active SSE closes and both old-token reads fail. Explicit fresh local pairing must be required to authorize it again. Stop the bridge, verify the listener is closed and Tower has exited; session shutdown is a second rollback path. Remove persistent Pi registration if abandoning the pilot; withdraw firewall access/configuration as well.
5. Only after the first-device gates pass, authorize a second disposable device in a separately approved, time-bounded acceptance window. Verify independent access, selective revocation, stop/shutdown and closed-port behavior from that device. End the window by revoking both devices and stopping the gateway. Any unexplained exposure or cleanup failure blocks expansion.

Full UI/static assets, actions, memory, artifacts and Internet relay remain deferred; passing the pilot does not authorize any of them. See [SECURITY.md](SECURITY.md) for the boundary and rollback gates.

## Local device authentication

Device ids are stable operator-chosen identifiers: 1–64 ASCII letters, digits, underscores, or hyphens. `pair` creates a single-use credential and shows it once in the local editor UI for secure copying, not in notifications. It requires an interactive editor; UI delivery errors cancel that pairing. Closing the editor normally leaves the credential valid until exchange, expiry, or revocation. Do not paste credentials into chat or logs. `devices` shows only non-secret pending-pairing and session metadata; `revoke` immediately removes all pending pairings and sessions for that device. Explicit local pairing can authorize the same id again after revocation.

`src/device-auth.mjs` exports `DeviceAuth`: `createPairing(deviceId)` returns a credential, `exchangePairing(credential)` returns a bearer token and session id once, and `authenticate(token)` returns non-secret session metadata or `null`. Invalid, expired, or replayed exchange returns `null`. `revokePairing(credential)`, `revokeSession(sessionId)`, and `revokeDevice(deviceId)` return whether records were removed. `getStatus()` returns non-secret snapshots. No local command exchanges a pairing or displays a bearer token; the standalone gateway performs network exchange.

Defaults are five-minute pairings, eight-hour sessions, and a combined cap of 1,000 pending pairings plus sessions. Capacity exhaustion rejects new pairing without evicting existing authorization; every public operation cleans expired records. State is memory-only, so extension restart invalidates everything. `subscribeInvalidation(listener)` returns an idempotent unsubscribe function. It synchronously reports only frozen `{ sessionId }` records for individual/device session revocations, isolates listener exceptions, and retains no credentials. It is not a general event bus; expiry remains enforced by authentication housekeeping and gateway timers. Registrations are process-local and capped by `maxListeners` (default 1,000); callers must unsubscribe. Constructor options `now`, `randomBytes`, `pairingTtlMs`, `sessionTtlMs`, `maxRecords`, and `maxListeners` support deterministic testing; production uses Node crypto randomness and wall-clock time.

## Read-only boundary

The gateway forwards only `GET /api/sessions` and `GET /api/events`, with no query or body and exactly one `Authorization: Bearer <token>` header. `POST /bridge/pair` is a local exchange, not a Tower proxy route. Static assets, other APIs, and other methods are denied. `Last-Event-ID` is unsupported and rejected on the SSE route. Tokens in URLs or cookies never authenticate. Use a fetch/HTTP streaming client capable of setting Authorization; native browser EventSource and UI integration are out of scope. The older `authorizeTowerRequest` policy does not grant additional gateway authority. See [SECURITY.md](SECURITY.md).

**Conditional dashboard exception.** With `serveTowerUi` (environment: `GENTLE_TOWER_BRIDGE_UI=1` alongside the full insecure-LAN set) the gateway additionally forwards only the subtree of the live announced capability path: `GET`, `HEAD` and `POST` (GET/HEAD never carry a body), exact client-facing Host, exact same-origin `Origin` required for POST and optional for GET/HEAD, bounded request and response bodies (`headerCount`/`headerBytes` bound the upstream headers actually forwarded to the client; all upstream headers are still validated, and total received header bytes remain bounded by the transport's `maxHeaderSize`), no redirects or upstream error pages, bodyless `HEAD`, `204`, and `205` responses allowed without a `Content-Type`, SSE relayed raw under the same operation deadline (a single fixed `deadlineAt` set from `limits.timeoutMs` and never renewed, as on the API routes; when it cuts the relay a browser `EventSource` client reconnects automatically), the upstream `Content-Security-Policy` copied verbatim or — when the upstream omits it — the dashboard's own proven policy served instead (never `default-src 'none'`), and a generic not-running response for capability-shaped paths when Tower is absent (any other path is denied as usual). Dot segments, empty segments (`//`), percent-encoded separators and backslashes, encoded control bytes, and multi-depth encoding layers are denied (raw checks plus a bounded controlled decode of the path that fails closed as ambiguous beyond its bound), while legitimate encoded characters (e.g. `%20`, a literal `%` spelled `%25`) pass and the raw path is forwarded unchanged, the normalized destination is re-checked against the capability subtree, proxy-forwarding and hop-by-hop headers plus client identity/authorization headers (`Authorization`, `X-Real-IP`, any `*Client-IP` spelling — the wildcard covers `True-Client-IP`, `X-Cluster-Client-IP` and `Fastly-Client-IP`, each ending in `Client-IP` — plus the explicit entries `CF-Connecting-IP`, `CF-Pseudo-IPv4`, `Client-IP-Version`, `X-Original-Forwarded-For`, `X-Remote-Addr`, `X-Remote-IP`, each matched by name because the `*Client-IP` wildcard does not cover them) are stripped while this origin's cookies pass through, and the bearer API above is unchanged. Every dashboard-exception response is deliberately sent with `Connection: close`: on the untrusted LAN this trades keep-alive latency for socket-registry simplicity and deny-safety (a connection is never reused with unread rejected input). The UI SSE stream slot is taken only after the upstream response arrives — its content type is known only then — so an over-limit burst may open one extra upstream request per denial; the `connections` cap is the backstop. Without the flag every UI path stays denied, and loopback/VPN modes reject the flag entirely.

The bridge drops the browser's `Origin` on all dashboard requests. Only for an admitted dashboard POST does it set an upstream `Origin`, derived from Tower's validated loopback URL.

## Standalone gateway core

`src/gateway.mjs` exports `createGateway({ auth, getTarget, authority, origins, ...options })`, returning `{ handler, server, listen, close, invalidateTarget }`. Supply a `DeviceAuth`, a provider returning the dedicated `TowerProcess.getTarget()` announcement, the exact client-facing Host authority (including port if used), and an array of exact permitted origins. Only for loopback + ephemeral port, `authority` may be omitted: `listen()` derives the accepted authority from its own bound address, never from a request Host; before listen, admission fails closed. For non-loopback binds, authority and origins (possibly an explicitly empty array) must be configured. A missing Origin is permitted for header-auth clients; a supplied Origin must match. No forwarded header establishes trust.

`listen()` defaults to `127.0.0.1` and port `0` (ephemeral) and resolves the bound address. For the recommended remote deployment, set `bindHost` to an explicit VPN interface IP and `allowVpnBind: true`; this HTTP core neither provisions TLS nor verifies VPN membership. The separate `allowInsecureLanBind: true` acknowledgement permits only one exact canonical RFC1918 IPv4 address and carries the interception warning above. The two acknowledgements cannot be combined. `serveTowerUi: true` widens the admitted surface to the live capability subtree documented above and is valid only together with `allowInsecureLanBind`; it is off by default, so loopback and VPN reject it. Both non-loopback modes require explicit authority and origins; wildcard binds remain rejected. Never expose either mode through router port-forwarding or to the public Internet. `listen()` shares one attempt and is idempotent; after full close it rejects. Await `close()` to stop admission, abort active operations and streams, destroy idle/active sockets, and await server/operation cleanup (bounded by `limits.timeoutMs`, rejecting if completion cannot be proven). Repeated/concurrent close shares cleanup. The socket registry is capped by `limits.connections`. Node's `server.close()` alone does not cancel active streams. `invalidateTarget()` cancels current work without disabling the listener. Alternatively provide `subscribeTargetInvalidation(listener)` returning an unsubscribe; the gateway releases it on close.

`registerTowerBridge(pi, options)` wires one shared TowerProcess, DeviceAuth and gateway. Inject `towerOptions`, `authOptions`, `gatewayOptions`, or trusted `tower`, `auth`, `gatewayFactory` implementations for testing/embedding. Production defaults need no configuration. To deploy on a VPN, a trusted embedding must supply `gatewayOptions: { bindHost: "<VPN IP>", port: <port>, allowVpnBind: true, authority: "<exact host:port>", origins: ["<exact origin>"] }`. Experimental LAN HTTP uses the exact object or all-or-nothing environment interface documented above. Environment configuration never carries credentials; forwarded headers are never configuration.

Pair with `POST /bridge/pair`, `Content-Type: application/json`, and exactly `{ "credential": "<single-use credential>" }` (at most 1 KiB). No other fields, duplicate properties, compression, or chunked requests are accepted. On success the JSON response contains only `token`, `sessionId`, and `expiresAt`. Use that token only in the read routes' Authorization header. Responses are non-cacheable; errors are generic. Do not log either exchange body.

Defaults: 2 KiB request target, 16 KiB headers, 64 header fields, 1 KiB pairing body, 1 MiB buffered upstream body, 10-second operation deadline, 64 connections/active requests, five pairing attempts per actual socket address per 60 seconds, and 1,024 tracked rate-limit addresses. A full rate table denies new addresses rather than evicting live limits. `limits` overrides these named fields: `urlBytes`, `headerBytes`, `headerCount`, `pairBytes` (cannot exceed 1,024), `responseBytes`, `requestBytes` (maximum buffered request body for dashboard `POST` forwarding, default 1 MiB), `timeoutMs`, `connections`, `pairAttempts`, `rateWindowMs`, `rateAddresses`, `streams` (default 16 simultaneous SSE operations), and `eventBytes` (default 64 KiB per complete event, including delimiters). Every limit must be a positive safe integer. Buffered dashboard responses are capped by `responseBytes` (default 1 MiB): larger assets are denied by design — non-SSE response streaming is not implemented — so an embedder raising the cap for a larger dashboard must do so explicitly.

Tests may inject `now`, `setTimeout`, `clearTimeout` (a coherent clock/scheduler trio), `serverFactory` (Node `http.createServer` signature), and async `transport(url, { method, headers, body, signal, maxHeaderSize })`. The transport must honor cancellation, must not follow redirects, and returns `{ statusCode, headers, body }` with an async-iterable byte body; `method` and `body` are supplied for dashboard `POST` forwarding. Production uses Node HTTP directly with bounded headers, no redirects, and abort cancellation. Sessions responses are buffered and checked before release; only successful status 200 with `application/json` or an `application/*+json` media type is accepted (optional UTF-8 charset only). The body must decode as strict UTF-8 and parse as complete JSON. Capability checks cover raw text and decoded JSON keys/string values, normalizing percent-byte and Unicode escapes for at most four passes; still-decodable escapes beyond that bound are denied as ambiguous. Invalid percent signs elsewhere cannot suppress detection. All upstream response headers are discarded in favor of fixed JSON/security headers; the dashboard exception keeps only its own filtered, non-redirecting header set: only `Content-Type`, `Content-Security-Policy` and `X-Frame-Options` are copied from the upstream response, and every other upstream response header (including `Set-Cookie`, `ETag`, `Last-Modified`, `Content-Length`) is discarded by design — the dashboard sets no cookies and Node re-derives framing.

### SSE contract

The operation deadline includes asynchronous target acquisition, transport establishment, and the entire stream; it is not reset by events. Authenticate once, binding work to the non-secret session id and exact expiry. Session/device revocation, exact expiry, downstream disconnect/abort/close, upstream error/close, deadline, or gateway `close()` cancels the bound work. Unrelated sessions survive. Timers, invalidation registrations, stream slots, and per-operation listeners are released on every exit. Tower target invalidation cancels bound work synchronously, including stalled target acquisition and downstream backpressure; recovery requires fresh requests.

Upstream SSE requires status 200 and `text/event-stream` (optional UTF-8 charset only). Compression, cookies, redirect, authentication, CORS, and semantic hop-by-hop headers are rejected before downstream headers. The built-in HTTP adapter consumes Node's ordinary `Connection: close/keep-alive` and `Transfer-Encoding: chunked` framing; other such fields remain forbidden. Injected transports return de-framed headers. Only a fixed upstream `Accept: text/event-stream` is sent; remote credentials/forwarding headers never pass through. Downstream headers are bridge-owned `text/event-stream`, no-store, and the same security defenses as JSON responses.

Minimal grammar: fatal UTF-8; LF-only lines; complete events delimited by two LF bytes. CR/CRLF, BOM, NUL, DEL and controls other than tab/LF are rejected. Lines are comments (`: text`) or the standard `data`, `event`, `id`, `retry` fields, with optional colon and a single optional leading value space. Event names are 1–64 ASCII letters/digits/underscore/hyphen; ids are 0–128 ASCII letters/digits/underscore/dot/hyphen; retry is 1–10 decimal digits with value at most 2,147,483,647. Data/comments are event-size bounded UTF-8 text; data may be plain text or JSON. Empty/unterminated tails at EOF are not silently dispatched (any nonempty partial event is rejected). No resume state is retained.

Each complete event is buffered and validated before release, never the infinite stream. Capability checks use the JSON normalization boundary for raw bytes, decoded field values, and parsed JSON strings/keys. Fixed-size normalized suffixes also check adjacent event/field fragments; the completing event is withheld on a match. A violation after headers closes the connection without an error payload or internal details. Downstream backpressure pauses upstream pulls and races drain against cancellation. The body returned by an injected streaming transport must be a cancellable async iterable of byte chunks; EventEmitter-style `error`/`close` notifications allow immediate upstream failure cancellation even while downstream is backpressured. Production uses Node's cancellable response stream.

## Development

```bash
npm test
```

The package uses Node's built-in test runner and has no runtime dependency outside the Pi host.

Before proposing a change, preserve the fail-closed defaults: loopback by default, explicit non-loopback configuration, exact authorities/origins, bounded operations, generic errors, and no capability data in diagnostics. Keep tests and documentation with the behavior they describe.

## Built with Gentle Shell

This extension was designed and verified with [Gentle Shell](https://github.com/Gentleman-Programming/gentle-shell) and the [Gentle AI](https://github.com/Gentleman-Programming/gentle-ai) development workflow.

<p align="center">
  <a href="https://github.com/Gentleman-Programming/gentle-ai">
    <img width="280" src="https://raw.githubusercontent.com/Gentleman-Programming/gentle-ai/main/docs/assets/brand/built-with-gentle-ai.png" alt="Built with Gentle-AI">
  </a>
</p>

Gentle Tower Bridge is an independent community extension and is not an official security boundary or hosted service of the Gentle Shell project.

## License

[MIT](LICENSE) © Gentle Tower Bridge contributors.
