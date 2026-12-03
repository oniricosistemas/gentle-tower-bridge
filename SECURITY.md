# Security model

Gentle Tower Bridge crosses Tower's loopback trust boundary. It must be treated as an authentication and authorization component, not as a general reverse proxy.

## Initial trust boundary

```text
remote browser -> authenticated bridge -> tokenized Tower loopback server
```

The remote browser is untrusted. The bridge is trusted with the upstream Tower capability. The upstream capability must never appear in remote URLs, HTML, logs, redirects, or error messages. The explicit LAN UI exception below is the sole accepted violation of the first clause: there the capability is the operator-chosen entry URL over plain HTTP.

## Initial authority

The first stage is read-only and fail-closed:

| Request | Decision |
| --- | --- |
| `POST /bridge/pair` | Local single-use exchange only |
| Authenticated `GET /api/sessions`, no query/body | Allow |
| `GET` static Tower resource | Deny (deferred) |
| Authenticated `GET /api/events`, no query/body/resume header | Allow bounded read-only SSE |
| Every other method | Deny |
| `/api/action` | Deny |
| `/api/memory/*` | Deny |
| `/api/artifact` | Deny |
| Unknown `/api/*` route | Deny |
| Encoded separators, backslashes, NULs, or dot segments | Deny |

The gateway enforces this narrower policy in `src/gateway.mjs` before any upstream request is created. The unchanged `src/security-policy.mjs` retains the earlier planned read-only surface for compatibility; its static/SSE permissions do not authorize gateway requests.

**Conditional dashboard exception.** `serveTowerUi: true` (environment `GENTLE_TOWER_BRIDGE_UI=1` with the full insecure-LAN set) widens admission to the subtree of the live announced capability path only: `GET`/`HEAD`/`POST`, exact client-facing Host, Origin absent or exactly same-origin, bounded bodies, successful non-redirecting upstream responses only, raw SSE under the same operation deadline, and a generic not-running response. The dashboard is fully interactive — including agent controls — and every request and response is plain HTTP observable on the LAN; the capability URL is the only gate. Without the flag this exception does not exist, and loopback/VPN configurations reject the flag.

## Local authentication core

`DeviceAuth` uses only Node built-in crypto. Pairing credentials and bearer tokens have 256 random bits. Private in-memory maps retain only domain-separated HMAC-SHA-256 digests under a per-instance random key, never bearer or pairing plaintext. Authentication uses keyed digest lookup rather than plaintext comparison. Session ids use a separate digest domain and cannot authenticate. Credentials are returned only at creation/exchange; status snapshots contain only device ids, session ids, and expiry times.

Pairings expire after five minutes and are consumed before session issuance, including when issuance fails. Sessions expire after eight hours. Exact expiry boundaries fail closed. Device revocation synchronously removes every associated pairing and session; individual session and pairing revocation are also supported. Revocation does not permanently ban an id: a local operator may explicitly pair it again. A combined 1,000-record limit rejects new pairing without eviction, and all public operations sweep expired records. No separate unbounded device registry is retained. Restart discards all authorization.

Local commands never notify pairing credentials, session bearer tokens, or the Tower capability token. Pairing credentials are shown in the local interactive editor only; local screen/clipboard protection remains the operator's responsibility. These guarantees do not protect against a compromised host, malicious injected clock/random source, or process memory inspection. The system clock must remain trustworthy. The authentication core itself opens no listener. The gateway exchanges pairings and authenticates sessions reads/events; extension start brings it up only after Tower readiness.

## Remote gateway boundaries

Loopback/ephemeral is the default and a trusted encrypted VPN with host firewall restrictions remains the recommended remote boundary. VPN binding requires an explicit numeric interface IP and `allowVpnBind: true`; the core cannot establish that the selected interface actually belongs to a VPN. Wildcard binds are rejected. The gateway has no TLS, Internet relay, device-administration API or UI. The extension owns deterministic Tower-first start and gateway-first stop/shutdown; failed gateway startup rolls Tower back. Local pairing/device commands work while stopped.

A separate experimental exception permits plain HTTP on exactly one canonical private RFC1918 IPv4 address only when `allowInsecureLanBind: true` is supplied. This is not a security claim: pairing credentials, bearer tokens, sessions and events can be intercepted or modified on the local network. It rejects loopback, wildcard, public, CGNAT, link-local, multicast, IPv6/mapped IPv6, hostname, CIDR and noncanonical literals. The LAN and VPN acknowledgements cannot be combined. Start (success or failure), running-status, and every command issued while the LAN listener is active repeat a fixed secret-free warning. Never use router port-forwarding or expose this listener to the public Internet.

Host is mandatory and exact, and any Origin must be in the configured exact origin set. Only the loopback/ephemeral default may omit configured authority: it is derived from the server's actual bound address, never an incoming Host, and admission fails closed before bind. Either non-loopback mode requires its distinct explicit acknowledgement, authority and origins. The installed extension accepts only the documented all-or-nothing non-secret `GENTLE_TOWER_BRIDGE_*` set for insecure LAN activation; partial, noncanonical, public-address, mismatched-authority, or malformed-origin configuration fails with a fixed generic error. Empty origins explicitly selects header-auth clients. No network value is inferred. No CORS headers are emitted. Forwarded headers and cookies grant no authority and are not forwarded upstream. Only exact raw route spellings are admitted before any URL normalization, excluding absolute targets, queries, fragments, percent encodings, and traversal. Duplicate headers, ambiguous framing, upgrades, chunked requests, and GET bodies fail closed. Header, URL, body, deadline, connection, and active-operation bounds apply. Pairing has a bounded per-socket-address rate table; forwarded IPs never affect it. Authentication is still bounded by connection/deadline limits, not a separate per-bearer rate table.

Only a revalidated loopback Tower announcement supplies the upstream capability prefix. The gateway reconstructs the sessions/events destination itself. Only proven `Accept: application/json` may pass through for sessions; SSE uses fixed `Accept: text/event-stream`; remote Authorization, Host, Cookie, Origin, Referer, forwarding, and hop-by-hop headers never do. Node synthesizes its own upstream Host. Redirects and non-200 upstream statuses are rejected. For sessions, the complete bounded response body and every upstream header are checked for the capability URL/token before any bytes are released. Upstream responses require a JSON media type (`application/json` or `application/*+json`, with optional UTF-8 charset only), fatal UTF-8 decoding, and a successful complete JSON parse. Checks inspect raw JSON and decoded keys/string values. Percent-byte and Unicode escapes are normalized independently for at most four passes, so an unrelated invalid percent cannot suppress detection; remaining decodable escapes at the bound fail closed. Compressed upstream bodies are rejected. All upstream headers are discarded, including Set-Cookie, Location, authentication and CORS headers. Responses use fixed JSON content type, no-store, nosniff, restrictive CSP, no-referrer and frame denial. Errors never include internal exceptions, device metadata, bearer credentials, or upstream addresses. The gateway has no logging path.

Invalid/replayed credentials and rejected requests preserve live authentication records; normal authentication housekeeping can remove expired records. Pairing retains DeviceAuth's existing consume-before-issuance semantics if credential generation itself throws: a failed issuance cannot replay a pairing. This core does not add persistence or rollback to DeviceAuth.

### Streaming cancellation and event boundary

`GET /api/events` authenticates once and binds work to the returned non-secret session id and exact expiry, not to retained bearer plaintext. DeviceAuth provides bounded, process-local invalidation subscriptions carrying only `{ sessionId }`; revocation notification is synchronous, listener exceptions are isolated, and unsubscribe removes the registration. Public authentication operations still sweep expired records. The gateway uses injected clock/scheduler-compatible timers for exact expiry and a total operation deadline, including asynchronous target acquisition. Already-cancelled work cannot start transport. Stalled providers/transport/body/drain waits cannot retain active operation slots past cancellation. `close()` cancels all active gateway work and stops admission; `server.close()` alone is only graceful listener shutdown.

Active streams and complete event bytes have separately validated named limits (`streams`, `eventBytes`). Each event is buffered before release, with fatal UTF-8, LF-only framing, and the documented minimal grammar in README. CR/CRLF, BOM, NUL, unsafe controls, unknown fields, invalid bounded event/id/retry values, oversized events and unterminated EOF tails fail closed. Plain text data and valid JSON data are supported. Raw events, field values and decoded JSON keys/strings use the same bounded fail-closed capability normalization as sessions. Fixed-size suffixes detect adjacent capability fragments across events; only already-approved earlier events may have been emitted when a later completing fragment is rejected. There is no whole-stream buffer or replay/resume map. `Last-Event-ID` is rejected. URL/cookie credentials and native browser EventSource are unsupported.

SSE upstream responses require status 200 and exact `text/event-stream` with at most a UTF-8 charset. Compression (including an explicit identity encoding), cookies, redirects, authentication/CORS and semantic hop-by-hop headers are rejected. The built-in adapter consumes only Node's validated ordinary close/keep-alive and chunked HTTP framing, which never survives as application headers. Injected transports supply de-framed headers. Bridge-owned no-store/security headers are emitted only after upstream header validation. An unsafe event after headers destroys the response without releasing that event or internal details.

Expiry, relevant session/device revocation, client disconnect/abort, gateway close, deadline, or upstream close/error cancels active sessions reads and SSE. Unrelated sessions remain authorized. Backpressure pauses upstream pulls and races drain against cancellation; upstream error/close observers remain active during that wait. Every exit releases timers, invalidation subscriptions, request/response/upstream observers and stream/operation slots. Injected transports must honor abort, destroy their byte source and signal errors/close while a reader is blocked; arbitrary external providers cannot be forcibly terminated, but their late results cannot start transport and late transport bodies are destroyed.

TowerProcess supplies bounded, exception-isolated, synchronous target invalidation subscriptions containing only frozen empty records, never a capability or URL. Current operations are immediately aborted on target stop/failure/exit, including target acquisition and backpressured streams. The listener may remain available, but reads fail closed without a target. Restart permits fresh authenticated requests, never continuation of an old stream. Full gateway close stops admission immediately, cancels operations, destroys sockets using a connection-limited registry and awaits bounded completion. Listen/close and integrated starts/stops share concurrent attempts. Session shutdown awaits gateway cleanup before Tower termination. Local status/start show only bind addresses; errors remain generic. Failed spawn clears ownership without requiring an exit event.

Synthetic loopback subprocess + HTTP/SSE tests exercise pairing/replay, unauthorized reads, denied action/static routes, revocation cancelling SSE, explicit reauthorization, target loss/restart, extension stop/shutdown and closed-port cleanup. They establish repository lifecycle behavior and the read-only boundary, not installed Tower compatibility, actual Pi extension loading, full Tower UI compatibility or production VPN deployment readiness.

### Compatibility probe and evidence boundaries

`npm run check:installed -- --bin /absolute/path/to/gentle-shell` is an opt-in execution of a trusted launcher, never part of the default test suite. Alternatively set `GENTLE_SHELL_BIN` to a strict absolute launcher path. The checker neither installs the extension nor mutates persistent Pi settings. It uses `TowerProcess`, `DeviceAuth` and the gateway with a private temporary HOME/config/working directory and an allowlisted environment, not the operator's data. Isolation sets the Pi controls `PI_OFFLINE=1`, `PI_SKIP_VERSION_CHECK=1`, and `PI_TELEMETRY=0`; no unverified `GENTLE_SHELL_*` offline/version controls are claimed. See README for exact variables, PATH, deadlines, output stages and installation/removal examples.

It keeps capability URLs, credentials, bearer tokens and exchange/read bodies in memory only. Child stdout is consumed privately and stderr ignored; exceptions are replaced by fixed stage labels. Success requires a network pairing exchange, sessions JSON, one complete data SSE event, revocation and child/listener cleanup. Signals use the same cleanup path. The CLI retains SIGINT/SIGTERM handlers through a 10 ms timer-backed settlement window plus the following event-loop turn before deciding output/removing handlers; a signal delivered there forces only the fixed cleanup failure. This bounded grace covers OS delivery immediately after temporary-root removal and leaves the API unchanged. Abort/total-deadline expiry remains authoritative through cleanup and forces the fixed `cleanup` failure stage before return. Nonzero numeric child exits fail cleanup; exit 0 and bounded TERM→KILL signal termination retain their normal success semantics. Tree removal is awaited, subject to OS filesystem availability. Temporary homes and offline flags are not a sandbox: a trusted wrapper can ignore flags or create detached descendants. Do not execute an untrusted launcher or infer network confinement from this check.

Synthetic launcher evidence does not become installed compatibility evidence. A separately authorized real check demonstrates only the configured Tower contract in isolation; it does not prove Pi discovery/extension loading, UI assets/actions, all SSE variants, real data safety, or remote VPN access. Isolated Pi loading needs its own separately authorized proof. Actual VPN pilot acceptance needs real operator-controlled interfaces, encryption, firewall and devices; no such evidence follows from loopback tests.

### Operator pilot gates and rollback

Before any remote pilot, explicitly approve the interface IP, port, Host authority and origins. For the recommended path, confirm VPN encryption and a firewall allowlist for disposable test devices. The experimental LAN path instead requires the distinct insecure acknowledgement, an exact RFC1918 IPv4 interface, a firewall allowlist, and explicit acceptance that HTTP traffic is interceptable. Never bind a wildcard, combine VPN/LAN acknowledgements, use router port-forwarding, or expose this listener to the Internet. A trusted embedding supplies explicit gateway options, or the installed extension consumes the complete documented non-secret environment set; forwarded headers and auto-detected network interfaces are never configuration.

Gate the pilot on synthetic tests, separately authorized installed compatibility, and separately authorized isolated Pi loading. Start with one disposable device, private credential delivery, sessions/events only, and a short operator-chosen acceptance window. Check unauthorized reads, pairing replay, denied actions/static assets, allowed reads, active-stream cancellation on revocation, denial of old credentials and explicit fresh pairing. Stop/shutdown must close the listener and Tower process. Revoke and stop on any unexpected behavior; withdraw firewall permissions and remove persistent registration if abandoning deployment. Never retain bodies/tokens as evidence. A successful LAN experiment does not demonstrate confidentiality or make HTTP safe.

Only after first-device acceptance may the operator approve a second disposable device and a separate bounded window. Check independent authorization and selective revocation, then verify stop/shutdown and closed-port cleanup remotely. Revoke all pilot devices and stop at the end of the window. Full UI beyond the opt-in LAN dashboard exception, static assets, actions, memory, artifacts and Internet relay are explicitly deferred, not unlocked by a passing pilot.

## Deferred authority

Remote actions, Engram memory, and artifacts are intentionally out of scope for the first stage. They must not be enabled by broadening the proxy. Each requires a separately named capability, explicit threat analysis, tests, and local confirmation where appropriate.

## Internet access

Internet relay support is a later stage. Transport TLS alone does not protect content from the relay. If the relay must not read Tower data, browser-to-bridge end-to-end encryption is required in addition to authenticated transport.
