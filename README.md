# Twilight

A portable, single-binary Cloudflare WARP tunnel client written in Go — real device registration against the same client API the official Android app uses, a userspace WireGuard tunnel that needs no virtual NIC and no admin rights, loopback HTTP and SOCKS5 proxies, a per-user Windows system proxy toggle, DNS resolved inside the tunnel with DNS-over-HTTPS as a loss-proof fallback, known-domestic hosts bypassed to the direct network, and a minimal white control UI served from one embedded HTML page at `http://127.0.0.1:9090`. Everything that happens — startup steps, endpoint sweeps, WireGuard handshake retries, every proxied connection with its byte counts, every failure with its reason, every DNS lookup's transport — is written to `twilight.log`, mirrored on the console and streamable in the UI's Logs panel. Double-clicking the exe always works: ports fall back when busy, errors and crashes keep the console open instead of flashing away, and the reason is always in the log. Nothing is installed, no service is created, and the official WARP client stays untouched: deleting the binary and its data folder is the complete uninstall.

---

## Contents

- `go.mod`, `go.sum` — module manifest (Go 1.26) and two pinned dependencies: `golang.zx2c4.com/wireguard` (the WireGuard device and the gVisor netstack) and `golang.org/x/sys` (Windows registry). Everything else is the standard library.
- `cmd/twilight/main.go` — verb dispatch (`serve`, `register`, `status`, `rotate`, `version`, `help`; no arguments means serve), the serve wiring (logging first, settings, tunnel manager, loopback proxies with port fallback + the domestic-bypass router, UI server with port fallback, system-proxy hooks, graceful shutdown), pause-on-error and panic capture so a double-clicked exe can never flash away with the reason unread.
- `internal/logx/logx.go` — the logging system: every event fanned out to the console (INFO+ by default, `--debug` for everything), `twilight.log` in the data directory (everything, 4 MB rotation keeping one `.old`), and an in-memory ring buffer the UI streams through `/api/logs`.
- `internal/config/config.go` — the single on-disk artifact `twilight.json`: the Identity struct, data-directory resolution, load/save at 0600.
- `internal/settings/settings.go` — user preferences (`twilight-settings.json`): the domestic-bypass toggle.
- `internal/resolver/resolver.go` — the DNS core: a wire-format resolver that races the netstack's UDP path against DNS-over-HTTPS (TCP/TLS inside the tunnel), falls back to DNS-over-TCP, with a TTL-honouring cache, single-flight coalescing and health counters for the UI.
- `internal/cnsites/cnsites.go` — the embedded domestic-suffix list and matcher behind the bypass toggle (hosts that go direct instead of through the tunnel).
- `internal/registrar/registrar.go` — the Cloudflare WARP client API: registration, live device status, response normalization (port 0 → 2408, `/32` //`128`), error unwrapping.
- `internal/wireguard/keys.go` — X25519 keypair generation through `crypto/ecdh` with the WireGuard private-key clamping.
- `internal/tunnel/tunnel.go`, `internal/tunnel/dns.go` — the userspace WireGuard session: the endpoint-candidate sweep (nominated host × WARP ports, then known fallback hosts) with handshakes read straight from the device and traffic-verified adoption, the watchdog that rebuilds a dead (or repeatedly degraded) tunnel by itself, on-demand reconnect (`Rotate`), the phase machine the UI renders, the netstack dialer bridged to the resolver, the liveness probe and `/cdn-cgi/trace`.
- `internal/proxy/proxy.go` — the loopback proxies: HTTP/1.1 with CONNECT and a minimal SOCKS5, both routing through the tunnel or directly (domestic bypass); every connection accounted in the log (target, duration, bytes both ways, transport used, the exact failure reason), handler panics recovered.
- `internal/sysproxy/` — the per-user Windows system proxy toggle and crash self-heal (`sysproxy_windows.go`), and the no-op build for other platforms (`sysproxy_other.go`).
- `internal/webui/server.go`, `internal/webui/index.html` — the control UI: one embedded page and the small JSON API it polls (status incl. DNS health + bypass counters, settings toggle, log stream).
- `CHANGELOG.md` — version history.

---

## How it works

### What "the app" is

`twilight` with no arguments (or `twilight serve`) is the whole product — double-clicking `twilight.exe` runs exactly this. It starts:

- the **logger** — `twilight.log` opens before anything else, so even a very early failure is recorded;
- the **tunnel manager** — idle until you press Connect;
- the **loopback proxies** — HTTP on `127.0.0.1:8080`, SOCKS5 on `127.0.0.1:1080`, listening from launch, dialing only while connected; a busy port falls back to the next one (8081-8083 / 1081-1083) with a warning line instead of aborting — the UI always shows the actual addresses;
- the **UI server** — one embedded HTML page plus a JSON API on `127.0.0.1:9090` (fallback 9091/9092), bound to loopback only; and
- the **system-proxy hooks** — Windows-only, pointed at the HTTP proxy's actual address, on for the whole connect session (probing and reconnecting included), off on disconnect.

It opens the UI in your default browser (best-effort; `--no-browser` skips it, `--ui-addr` moves it) and prints the same URLs in the console. Ctrl+C — or closing the console window — disconnects the tunnel, restores the system proxy and shuts the server down, in that order on purpose, so a Ctrl+C is a clean disconnect, not a process kill.

The UI is a real UI that happens to live in a browser tab. That is deliberate: it keeps the GUI goal — a white, minimal, one-button surface — without shipping a browser runtime, an Electron layer or any second binary. The page is a hundred-odd lines of HTML/JS embedded in the executable with `go:embed`; the console window is the engine, and Ctrl+C is the off switch.

### What Connect actually does

Connect starts a *session*, and the session owns its whole lifecycle — the UI just renders the phase:

1. **The endpoint sweep.** Cloudflare nominates the anycast host but leaves the port to the client; on networks that throttle or DPI-filter WireGuard UDP, one fixed host:port pair is exactly what makes WARP tools hang on "connecting" forever. Twilight builds an ordered candidate list — the stored (last-working) endpoint first, then the nominated host across 2408/500/1701/4500, then known WARP anycast fallback hosts on 2408/500, bounded at 12 candidates — bringing up a fresh userspace device per candidate. Handshake progress is read straight from the device (`IpcGet`, the same state `wg show` prints) every 300 ms within a 7-second budget, so a working endpoint is confirmed in a second or two and can never be misclassified by a blind dial; the candidate is then required to carry a real TCP dial before it is adopted or persisted, so a handshake-only endpoint (an overloaded anycast site) can never be latched as "working". While the sweep runs, the candidate's netstack is installed as soon as it exists, so browser requests flow the moment the endpoint actually works. After a full failed sweep the list rotates, so retries diversify instead of burning the budget on the same first candidates.
2. **The tunnel comes up.** A wireguard-go `device.Device` over a gVisor netstack TUN — IPv4 interface address from the identity, DNS 1.1.1.1 / 1.0.0.1, persistent keepalive 10 s, allowed IPs `0.0.0.0/0` + `::/0`, MTU 1380, hex-encoded keys via `IpcSet` (the file stores base64, WireGuard style). MTU 1380 is deliberate: WireGuard adds up to 80 bytes per packet, so the WARP-typical 1420 produced outer packets of 1480+ bytes — beyond the path MTU of PPPoE lines, mobile CGNATs and stacked tunnels, where oversized data packets are silently dropped and big TLS responses never arrive (the "page loads once, reload stalls" pattern). 1380 keeps outer packets ≤ 1460 bytes. The keepalive interval is 10 s (was 25) — on lossy paths the shorter cadence keeps NAT bindings and QoS flow state warm, so the tunnel stops decaying between user requests.
3. **The system proxy flips — and stays on.** On Windows the per-user proxy turns on as soon as a connect session is active and stays on for the whole session — probing, reconnecting, failed-and-retrying all included. Flipping it off during every reconnect made the browser fall back to the direct (often censored) path mid-session and re-negotiate everything when the tunnel came back; keeping it on turns tunnel outages into instant `502`s that browsers retry on their own, with nothing to reconfigure when the tunnel is back. If the toggle fails, the reason is shown in the UI note and retried every 10 s while the session lasts — the tunnel and manual proxies are never held hostage by it.

The phase machine is the contract between the engine and the UI: `probing` (the state line names the endpoint being tried) → `connected` (green; a liveness probe dials `1.1.1.1:80` every 2 s to keep it honest — and only counts a strike when both port 80 and port 443 fail, so a lossy path cannot false-strike on one dropped port) → `reconnecting` when the watchdog declares the tunnel dead — three failed probes in a row, **four probe failures within one minute** (the recurring-degradation pattern the field logs showed: a dropout every ~12 s that never crossed three *consecutive* misses), or a handshake older than 150 s (healthy paths rekey every ~2 min via keepalive-driven rekeying, so an older handshake means the UDP path is dead). Between probe failures the WireGuard device keeps retrying its own handshake every few seconds; if one lands, the probes go green again with zero connection loss — only real deaths trigger a rebuild, and a rebuild costs ~2 s once the stored endpoint answers. `failed` means a full sweep found nothing (the cause is named, and the sweep retries every 15 s). A session generation counter guarantees exactly one connect loop and one probe loop at any time. "Connecting" can no longer hang forever without saying what it is doing, and the UI shows live tunnel stats — current endpoint, seconds since the last handshake, ↓/↑ counters — so a stale tunnel is visible at a glance.

Disconnect tears everything down, then the exact previous proxy values are written back. The **Reconnect** button (also `POST /api/reconnect`) tears the live session down and restarts the sweep on demand — the same engine as the automatic recovery, user-triggered.

### The loopback proxies

Both are thin pipes sharing one dial function — the tunnel's — behind them:

- **HTTP** (`127.0.0.1:8080`): `CONNECT` (what every browser does for HTTPS) and absolute-URI forwarding; a failed tunnel dial answers `502 Bad Gateway` instead of hanging. The per-attempt dial budget is 8 s (was 15 — browsers gave up long before Twilight did), and a CONNECT that fails *fast* (an instant reset, a negative-cached DNS miss — the short loss bursts that made browsing feel like coin-flipping) is retried once.
- **SOCKS5** (`127.0.0.1:1080`): no-auth greeting, CONNECT command only, IPv4/domain/IPv6 address types, RFC 1928 failure replies.

**Domestic bypass.** When enabled (on by default, toggle in the UI, persisted in `twilight-settings.json`), hosts on the embedded curated suffix list (`internal/cnsites`: all of `.cn` plus ~110 known-domestic domains — 360/Qihoo, MediaV ad trackers, Aliyun, MSN.cn, Bing/Microsoft CDNs, Baidu, Tencent, ByteDance/Volces, ChatGLM, DeepSeek and friends) skip the tunnel entirely and dial straight out the local network. This is the China-profile win: antivirus updates, ad beacons and CN CDNs stop burning tunnel bandwidth and failing on the lossy cross-border path (they were ~half the failure lines in the field logs), and the tunnel's whole budget goes to the sites that actually need it. The safety rule is strict: only known-domestic suffixes are ever bypassed — censored or unknown domains are never sent direct, and IP-literal hosts are never bypassed (no GeoIP on board), so the feature cannot weaken the anti-censorship behavior of anything that needs the tunnel. Every bypass decision is logged and counted (the UI shows the hit counter).

They listen from launch, even before any registration, so an app pointed at them manually gets a clean "connection failed" while disconnected instead of a refused port. There is no authentication because both bind to loopback only — the boundary is the address, not a password.

### Logging — what happened, and why

Everything Twilight does lands in one timeline, written to three places at once:

- **`twilight.log`** (in the data directory, next to `twilight.json`) — everything, DEBUG and above, from the first line of startup. This is the file to send with a bug report. It rotates past 4 MB (the previous generation is kept as `twilight.log.old`), and `GET /api/logs/file` downloads it straight from the UI.
- **The console** — INFO and above (state changes, connections closing with their byte counts, failures, reconnects), so the window you launched shows the action live. `--debug` mirrors the full detail there too.
- **The UI's Logs panel** — the same lines streamed through `/api/logs` (incremental: the page remembers a sequence number and fetches only new lines), color-coded by severity, with a download link for the full file.

What gets recorded, concretely: every startup step and the chosen data directory; every port bind (including the fallback when one is busy); the endpoint sweep — each candidate tried, each handshake, who failed and why; the WireGuard device's own internals (`Sending handshake initiation`, retry timers, bind errors) routed through the same log; every proxied connection — `CONNECT example.com:443 closed after 4.2s — 156.2 KB received, 3.1 KB sent` — and every failure with its exact reason (`tunnel is not connected`, DNS lookup failed, timeout); the watchdog's strikes, recoveries and rebuilds; system-proxy enable/restore/self-heal; registration calls; and any panic with a full stack trace. Fatal errors and panics additionally keep the console open ("Press Enter to close this window") so a double-clicked exe can never flash away with the reason unread — and even if it somehow did, `twilight.log` still has everything.

Level guide: **DEBUG** = per-connection detail and WireGuard internals; **INFO** = state changes and completed connections; **WARN** = failed requests, port conflicts, recoverable oddities; **ERROR** = lost tunnel, sweep failure, panics. `TWILIGHT_NOPAUSE=1` suppresses the pause-on-error for scripts.

### DNS

DNS is the single biggest reliability lever on a lossy tunnel, and the field logs were unambiguous about why: the old path resolved everything over **UDP inside the tunnel**, and WireGuard has no retransmission — a lost query is a lost lookup (`write udp 172.16.0.2 → 1.0.0.1: i/o timeout` on 45 lookups across 30 hosts in one 6-minute session, ~90% of all failures). Inner TCP survives the same loss because TCP retransmits; inner UDP simply dies.

So resolution now runs through `internal/resolver`, which speaks raw DNS wire format over three transports and races/falls back between them per lookup:

1. **UDP** — the netstack's resolver (fastest when the path is healthy), raced against…
2. **DNS-over-HTTPS** — Cloudflare `1.1.1.1`, as TCP/TLS *inside the tunnel*: retransmission makes it survive exactly the loss that kills UDP, and HTTP/2 keep-alive turns every query after the first into a single RTT (Cloudflare's TLS certificate covers `1.1.1.1` itself, so the handshake is hostname-free and nothing can be poisoned);
3. **DNS-over-TCP** — classic length-framed queries to `1.1.1.1:53`, the last resort.

First answer wins and cancels the other race arm; when both arms fail, the TCP fallback takes over. On top sit the lossy-tunnel essentials: a **TTL-honouring cache** (record TTL, floored at 60 s and capped at 5 min — Google/YouTube open dozens of connections to the same names), **single-flight** coalescing (a burst of CONNECTs for one host is one query, not dozens), a **5-second negative cache** so a dead domain cannot trigger a stampede, and a per-host 30-second throttle on failure logging. The OS resolver is never asked for tunneled domains — proxy mode has no DNS leak. The UI's status payload carries the live health counters (`ok / fail / via udp, DoH, tcp, cache`), so "is it DNS again?" is answerable at a glance.

One deliberate stabilization stands: the tunnel's interface is IPv4-only, and the resolver returns A records only. The netstack sorts AAAA answers first, so configuring the v6 address made every dual-stack site (Google, YouTube) try the v6 path — the first thing to break on the networks Twilight targets — before falling back to v4. Inside the WARP tunnel, IPv6 adds nothing IPv4 does not already reach.

### The system proxy toggle and self-heal

The Windows implementation touches exactly two values under `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` — `ProxyEnable=1` and `ProxyServer=<the HTTP proxy's actual address, normally 127.0.0.1:8080>` — after capturing the previous ones into the restore closure, then calls `InternetSetOptionW` (settings-changed + refresh) so running browsers pick the change up without a restart. Per-user on purpose: no UAC, other Windows accounts unaffected, and nothing machine-wide that could collide with the official WARP client.

Because a crash mid-session could leave the proxy pointing at a dead Twilight port, every launch runs self-heal: it clears the setting only when it points at a loopback Twilight HTTP-proxy port (`127.0.0.1:8080` through `:8083`, the primary plus the fallback ports) — Twilight's own signature — and never touches any other value the user had.

### Registration

Twilight registers a real WARP device against `api.cloudflareclient.com/v0a2158/reg` — the same programmatic interface used by `wgcf`-class tools — presenting an Android device profile with the `okhttp/3.12.1` user agent the real client sends. Both 200 and 201 are accepted; the response must carry an id, a token and exactly one peer. The stored identity is normalized on the way in:

- an endpoint port of `0` becomes `2408` — the API nominates anycast hosts and leaves the port to the client, which is what the official one does too;
- bare interface addresses get their WireGuard prefixes (`/32` for IPv4, `/128` for IPv6);
- DNS is pinned to 1.1.1.1 / 1.0.0.1.

`twilight status` and the UI's expiry line do a live `GET /reg/{id}` with the stored Bearer token — what they print reflects the server, not the local file. Error responses are unwrapped from the API's `errors[]` envelope and capped at 300 characters, so a failure message is a sentence, not a JSON dump. Registrations are observed to expire after roughly 90 days; the exact date is shown, and "New identity" (or `register --new`) replaces the device.

### Keys

One X25519 keypair per device, generated by the Go standard library (`crypto/ecdh`) — no `golang.org/x/crypto` dependency of Twilight's own. The private scalar is clamped the WireGuard way (`key[0] &= 248; key[31] &= 127; key[31] |= 64`) so the stored key is byte-identical in style to keys produced by the `wg` tools. The private key lives only in `twilight.json` and is never printed by any command or returned by any API endpoint.

### Portable state

Everything Twilight persists lives in the data directory: `twilight.json` — the identity (indented, hand-readable, written 0600, with a `version` field for future migrations) — and `twilight-settings.json` — the user preferences (the domestic-bypass toggle), kept separate so the identity stays a pure identity artifact that can be regenerated freely. Where the directory lives is decided the same way on every verb:

1. `--data-dir DIR` — always wins (created if missing);
2. `twilight-data/` next to the executable — the portable mode, probed by actually creating and removing a file, so a read-only location silently falls through instead of failing at first write;
3. the per-user config directory — `%AppData%\Twilight` on Windows, `~/.config/Twilight` elsewhere.

Moving the binary and its data folder to a USB stick and another PC is the supported workflow: the identity keeps working, nothing is re-registered, and nothing was left behind on the old machine.

One field is owned by the tunnel, not the API: after a successful connect, `endpoint_v4` records the endpoint port that actually worked. That is the M3 "pin" arriving early — the sweep starts from the remembered port every time.

### Why the exit IP can't be "chosen"

WARP assigns egress addresses from Cloudflare's shared pool; there is no API to pick one. What the build already does is pick the endpoint *host:port* that works on your network (the sweep above, with the working endpoint remembered), and the **Reconnect** button sweeps again on demand when the current anycast site degrades. The remaining M3 work is pinning a specific colo (verified via `/cdn-cgi/trace`) from a UI picker. Identity-level rotation stays `register --new`: a new device draws a new egress.

---

## Command line

| Command | Action |
|---|---|
| `twilight` or `twilight serve` | Run the app: UI at `http://127.0.0.1:9090`, HTTP proxy `127.0.0.1:8080`, SOCKS5 `127.0.0.1:1080` (busy ports fall back to the next), browser auto-opened. Any startup error or panic is logged, shown, and the console stays open until Enter |
| `twilight serve --no-browser` | Same, without auto-opening the browser |
| `twilight serve --debug` | Console mirrors everything, including WireGuard internals and per-connection detail (the log file and UI panel always have it) |
| `twilight serve --ui-addr ADDR` | Serve the UI on a different loopback address (no fallback when pinned explicitly) |
| `twilight register` | Register headless; refuses (exit 1) if an identity already exists |
| `twilight register --new` | Replace the identity with a fresh device (discards the old one) |
| `twilight status` | Print the local identity, then the live account state from Cloudflare |
| `twilight rotate` | CLI pin/rotate is M3; prints guidance — meanwhile the UI's **Reconnect** button sweeps endpoints on demand |
| `twilight version` / `twilight help` | Version string / usage |
| `--data-dir DIR` (every verb) | Where `twilight.json` and `twilight.log` live; default is exe-side `twilight-data/`, else the user config directory |
| `TWILIGHT_NOPAUSE=1` (env) | Skip the "Press Enter" pause on fatal errors — for scripts |

---

## Building

```
go build -trimpath -ldflags "-s -w" -o twilight ./cmd/twilight
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o twilight.exe ./cmd/twilight
```

The shipped binary is the Windows cross-compile; the source builds on any platform Go builds, with the system-proxy toggle compiling to a no-op off Windows. Dependencies are pinned in `go.mod` (`golang.zx2c4.com/wireguard` — the WireGuard device and the gVisor netstack — and `golang.org/x/sys` for the registry); the UI is embedded, so there is no asset pipeline, no Node and nothing to install besides Go.

---

## Known limitations

- Proxy mode, not a VPN: only apps that follow the system proxy (all major browsers) or that you point at the loopback proxies manually are tunneled. Raw sockets that ignore proxies bypass it — that is inherent to proxy mode. The system-wide TUN interface with a kill switch is M5.
- The system proxy toggle is Windows-only and per-user: other Windows accounts are unaffected, and on other platforms the toggle is a no-op (configure `127.0.0.1:8080` manually).
- The exit IP cannot be chosen; WARP draws from a shared pool. The endpoint sweep picks the *host:port* that works on your network and remembers it, and the Reconnect button sweeps again on demand; colo pinning is M3, and `register --new` remains the identity-level rotation.
- If every endpoint candidate — the nominated host on 2408/500/1701/4500 plus the known fallback hosts — is blocked, Twilight keeps retrying and says so in the UI — it does not (yet) switch transport. A TCP/QUIC fallback for fully UDP-blocked networks is future work.
- In-tunnel IPv6 is disabled by design (see DNS); v6-only sites would be unreachable — none of the major ones are.
- SOCKS5 has no authentication and supports CONNECT only — no UDP ASSOCIATE. The HTTP proxy has no caching and speaks HTTP/1.1.
- Registrations expire after roughly 90 days (Cloudflare-side, observed). A stale identity simply stops handshaking; the UI and `status` show the date, and re-registering fixes it.
- The first launch triggers a SmartScreen warning (the binary is unsigned) — "More info" → "Run anyway".
- One identity per data directory: no profiles, no import/export, no multiple devices.

---

## Testing checklist

Work through these in order after any change to the tunnel, the proxies, the system-proxy toggle or the UI — each targets a specific layer, so a failure narrows down where to look.

| # | Action | What you're checking | Expected result |
|---|---|---|---|
| 1 | Launch `twilight.exe` from a standard (non-admin) account on a clean machine | First run | Console window opens, browser opens `http://127.0.0.1:9090`; UI shows "Not registered yet" with a **Register device** button; no UAC prompt ever appears |
| 2 | Click **Register device** | Registration | After a few seconds the button becomes **Connect**; `twilight-data\twilight.json` exists next to the exe |
| 3 | Run `twilight register` in a console | Duplicate guard | Exit code 1, "already registered", no second device created |
| 4 | Click **Connect** | Tunnel + handshake | Amber state line names each endpoint being tried; a working one is confirmed in ~1-2 s and the dot turns green; the exit line shows an IP, a colo code and `warp=on` |
| 5 | Open a "what is my IP" site in a normal browser tab | End-to-end traffic | Page loads; the IP it reports matches the UI's exit line |
| 6 | Check Settings → Network & internet → Proxy while connected | System proxy | Proxy On, `127.0.0.1:8080`; the UI meta line says "System proxy: on" |
| 7 | Note the current proxy settings, click **Disconnect**, check again | Restore | Dot gray; proxy off (or exactly whatever it was before); ordinary browsing still works |
| 8 | While connected, close the console window, then relaunch | Crash self-heal | The leftover proxy pointing at `127.0.0.1:8080` is cleared at launch ("System proxy: off"); a non-Twilight proxy setting would have been left alone |
| 9 | `curl --socks5-hostname 127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace` while connected, then while disconnected | SOCKS5 proxy | Connected: succeeds with `warp=on` in the trace. Disconnected: a SOCKS failure reply, not a hang |
| 10 | `curl -x http://127.0.0.1:8080 https://www.cloudflare.com/cdn-cgi/trace` while connected | HTTP proxy CONNECT | Succeeds through the tunnel |
| 11 | `twilight status` | Live status | Local identity block, then enabled / warp enabled / account type / expiry from the API; when offline it prints `warning: live status unavailable` and still exits 0 |
| 12 | `twilight register --new` | Identity replacement | New device id and keys in `twilight.json`; Connect still works afterwards |
| 13 | `twilight rotate` | Stub contract | Prints the M3 notice and the `register --new` workaround; changes nothing |
| 14 | Move exe + `twilight-data/` to a USB stick, run on another PC | Portability | Same identity, no re-registration, works immediately |
| 15 | Run the exe from a read-only directory | Data-dir fallback | `twilight.json` lands in `%AppData%\Twilight`; the UI and every verb agree on the location |
| 16 | `twilight serve --data-dir D:\elsewhere --no-browser` | Explicit data dir | State created exactly there; browser not auto-opened |
| 17 | `twilight serve --ui-addr 127.0.0.1:9999` | UI address flag | UI reachable on the chosen address; proxies unaffected |
| 18 | Start a second instance while one is running | Port conflict fallback | The second instance logs `cannot bind 127.0.0.1:8080 … trying the next port`, comes up on the fallback ports (8081/9091), and its UI shows the actual addresses; the first instance is untouched |
| 19 | Close the console of a running instance, relaunch, and check the console on any error | No more flash-and-vanish | Startup errors print `error: …` and `Press Enter to close this window …`; the window stays open until Enter; everything is already in `twilight.log` |
| 20 | Click **Logs** in the UI while browsing through the proxy | Live log panel | Connections appear as `CONNECT … closed after … — X received, Y sent`; failures appear in red with the reason; "download full log" saves `twilight.log` |
| 21 | `twilight version` and `twilight help` | Console basics | Version string reads `twilight 0.3.0`; usage matches this README |
| 22 | Delete the folder (exe + `twilight-data`) | Uninstall | No registry value, no service, no file anywhere else; system proxy off |
| 23 | After a successful connect on a non-default port, open `twilight.json` | Port persistence | `endpoint_v4` records the port that worked; the next Connect tries it first |
| 24 | While connected, block outbound UDP for ~30 s (firewall), then unblock | Dead-tunnel recovery | Within ~10-20 s the state turns amber "Connection dropped — reconnecting…" and the sweep restarts from the stored endpoint; when the network recovers, it goes green again without pressing Disconnect |
| 25 | On a network that blocks WARP UDP entirely | Failed state | Red dot, "handshake failed on every endpoint candidate (2408/500/1701/4500 plus fallback hosts) — the network may be blocking WARP UDP; retrying automatically"; no silent hang |
| 26 | Watch the exit line during a long session | Trace robustness | Exit IP/colo stay visible while connected; a slow trace fetch no longer blanks them or stalls the state line |
| 27 | Load a heavy site (YouTube), then reload it | DNS cache | The reload resolves instantly from cache; parallel video-segment connections do not pile up duplicate lookups |
| 28 | On a non-Windows build (or with the registry write blocked), connect | System proxy honesty | The meta line stays "System proxy: off — Windows-only; use 127.0.0.1:8080 manually" — never a false "on" |
| 29 | While connected, click **Reconnect** | On-demand sweep | The session drops to amber "reconnecting…", the sweep runs (stored endpoint first), and the dot goes green again within seconds; the exit line refreshes; browsing recovers by itself |
| 30 | While connected, watch the meta line for a minute | Live stats | The endpoint, handshake age (should stay under ~2.5 min and reset every couple of minutes) and ↓/↑ counters tick along; counters grow while browsing |

---

## File map

```
cmd/twilight/main.go
├─ verb dispatch           → serve (default: no arguments = double-click
│                            behavior), register, status, rotate,
│                            version, help
├─ cmdServe()              → logging first (logx.Init), sysproxy.SelfHeal(),
│                            tunnel Manager, loopback proxies with port
│                            fallback (8080-8083 HTTP, 1080-1083 SOCKS),
│                            UI server with fallback (9090-9092), browser
│                            open; Ctrl+C → restore system proxy →
│                            disconnect tunnel → server shutdown (2 s)
├─ listenWithFallback()    → first free port wins; busy port = WARN log +
│                            next candidate, never a dead window
├─ fatal()/pauseBeforeExit() → error on console + in twilight.log, then
│                            "Press Enter to close this window" (skip with
│                            TWILIGHT_NOPAUSE=1) — no more flash-and-vanish
├─ panic recovery          → stack trace into the log, console stays open
├─ cmdRegister()           → --new / --data-dir; refuses to overwrite an
│                            existing identity without --new (exit 1)
├─ cmdStatus()             → local identity + live Cloudflare query
└─ printIdentity()         → device id, public key, addresses, endpoint,
                             dns, account; private key is only ever named,
                             never printed

internal/logx/logx.go
├─ Init()/Close()          → twilight.log in the data dir (0600, append,
│                            rotates past 4 MB keeping one .old)
├─ Debugf/Infof/Warnf/     → one emit path: ring buffer (1500 lines, seq-
│   Errorf, Verbosef       numbered for /api/logs), file, console (INFO+;
│                            --debug raises console to DEBUG)
├─ Since()/Recent()/Path() → incremental fetch for the UI, full fetch,
│                            file location for /api/logs/file
└─ HumanBytes()            → "15.3 KB"-style rendering shared by the log
                             lines and the UI status

internal/config/config.go
├─ Resolve()               → --data-dir > exe-side twilight-data (write-
│                            probed) > user config dir (%AppData%\Twilight
│                            or ~/.config/Twilight)
├─ Load()/Save()           → twilight.json at 0600, indented, versioned
└─ Identity                → device id, API token, WireGuard keys, client
                             id, peer public key, endpoints, interface
                             addresses, DNS, account type/status

internal/registrar/registrar.go
├─ Register()              → POST /v0a2158/reg (Android profile, okhttp/
│                            3.12.1 UA; 200 and 201 accepted; one peer
│                            required; 20 s timeout, 1 MB body cap)
├─ DeviceStatus()          → GET /v0a2158/reg/{id}, Bearer token
├─ withDefaultPort()       → endpoint port "0" → 2408 (brackets for IPv6)
├─ withPrefix()            → bare addresses → /32 (v4), /128 (v6)
└─ apiErrorText()          → unwraps the errors[] envelope, caps at 300
                             characters

internal/wireguard/keys.go
└─ GenerateKeyPair()       → crypto/ecdh X25519 + WireGuard clamping
                             (key[0]&=248, key[31]&=127, key[31]|=64),
                             base64 out; PublicKeyFromPrivate for checks

internal/tunnel/tunnel.go
├─ Manager.Connect()       → starts a session: candidate sweep (stored
│                            endpoint first, nominated host × 2408/500/
│                            1701/4500, then fallback hosts × 2408/500,
│                            capped at 12), working endpoint persisted
│                            back to twilight.json
├─ Manager.Rotate()        → tear down + restart the sweep on demand
│                            (UI Reconnect button / POST /api/reconnect)
├─ Manager.Disconnect()    → stops sweep + teardown, phase idle
├─ Manager.Status()        → phase / endpoint / handshake / uptime /
│                            handshake age / rx+tx counters / error
├─ Manager.Dial()          → dialer: literal IPs dial directly, hostnames
│                            through the cached single-flight resolver
├─ Manager.Trace()         → GET http://1.1.1.1/cdn-cgi/trace through the
│                            tunnel, 2 attempts, fully read, validated
│                            for ip/colo before display
├─ connectLoop()           → per-candidate bring-up; handshakes read from
│                            the device (IpcGet, 300 ms cadence, 7 s
│                            budget) + a traffic-verify dial before
│                            adoption; candidate netstack installed
│                            optimistically so traffic flows during a
│                            sweep; a full failed sweep reports and
│                            retries every 15 s (list rotates)
├─ pollLoop()/tick()       → 2 s watchdog: refresh peer stats (IpcGet),
│                            probe 1.1.1.1:80 (then :443 before counting
│                            a strike); 3 consecutive strikes, 4 strikes
│                            within 60 s, or a handshake older than
│                            150 s → teardown + sweep restart;
│                            generation counter = one loop of each, ever
├─ peerStats()             → handshake age + rx/tx from the device
└─ applyConfig() etc.      → IpcSet (hex keys, keepalive 10 s, 0.0.0.0/0
                             + ::/0); MTU 1380; IPv4-only interface on
                             the netstack

internal/tunnel/dns.go
├─ resolveHost()           → bridges into internal/resolver, handing it
│                            the current netstack's UDP lookup per call
└─ addrHostPort()          → literal host:port parsing for the resolver's
                             DoH/TCP dialer

internal/resolver/resolver.go — the DNS core (0.2.0)
├─ Lookup()                → cache + single-flight, then a per-lookup race:
│                            netstack UDP ∥ DoH (1.1.1.1, TCP/TLS inside
│                            the tunnel), DNS-over-TCP fallback; first
│                            answer wins; TTL-honouring cache (60 s–
│                            5 min) + 5 s negative cache
├─ buildQuery()/parseA()   → raw DNS wire format (golang.org/x/net/
│                            dnsmessage), A records only
├─ Stats()                 → ok/fail counters per transport for the UI
└─ shortErr()              → trims resolver errors to their informative
                             head (no more triple-wrapped log lines)

internal/cnsites/cnsites.go — the domestic-bypass matcher (0.2.0)
├─ Match()                 → suffix match against the embedded list
│                            (all of .cn + ~110 known-domestic domains);
│                            IP literals never match
└─ Count()/NoteHit()       → the UI hit counter

internal/settings/settings.go (0.2.0)
└─ Load()/SetBypassCN()    → twilight-settings.json at 0600; the toggle
                             survives restarts, defaults to on

internal/proxy/proxy.go
├─ HTTPProxy               → CONNECT + absolute-URI forwarding; failed
│                            dial → 502 with a plain-text reason; 8 s
│                            dial budget + one retry on fast failures;
│                            every connection logged at close (duration
│                            + bytes both ways + transport), failures at
│                            WARN; bypassed hosts dial via Direct
├─ SOCKS5Proxy             → no-auth greeting, CONNECT only, ATYP 1/3/4,
│                            RFC 1928 failure replies; same routing +
│                            logging
├─ route()                 → domestic bypass decision (Bypass predicate
│                            + Direct dialer), throttled per-host log
├─ pipe()                  → byte-counted relay (sent/received totals)
└─ guard()                 → per-connection panic recovery: one bad
                             connection can never take the process down

internal/sysproxy/
├─ sysproxy_windows.go     → HKCU Internet Settings: ProxyEnable/
│                            ProxyServer → the HTTP proxy's actual address;
│                            old values captured for restore;
│                            InternetSetOptionW refresh; IsEnabled;
│                            SelfHeal clears only a proxy pointing at a
│                            Twilight port (8080-8083); every transition
│                            logged
└─ sysproxy_other.go       → no-op build for non-Windows (manual
                             127.0.0.1:8080)

internal/webui/server.go + index.html
├─ index.html (embedded)   → the white single-page UI: state dot (gray /
│                            amber / green / red), phase-aware state line
│                            (names the endpoint being tried), main
│                            button (Register device / Connect /
│                            Disconnect), Reconnect + New identity +
│                            Logs, exit line, meta lines with live tunnel
│                            stats and the ACTUAL proxy addresses, 2 s poll
├─ Logs panel              → collapsible live view of the log, color-coded
│                            by severity, incremental fetch every 1.5 s,
│                            download link for the full twilight.log
├─ GET  /                  → serves the embedded page
├─ GET  /api/status        → registered / active / phase / endpoint /
│                            handshake / uptime / handshake age / rx+tx /
│                            error, actual http_proxy + socks5 addresses,
│                            system-proxy state and note, cached exit
│                            trace and expiry (never a blocking API call
│                            in the handler)
├─ GET  /api/logs          → the log ring: ?after=<seq> incremental,
│                            ?all=1 full buffer; {seq, lines}
├─ GET  /api/logs/file     → twilight.log itself, as a download
├─ POST /api/register      → {force}; 409 "already registered" without it
├─ POST /api/connect       → starts the session (returns immediately;
│                            sweep progress shows in the phases)
├─ POST /api/disconnect    → tunnel down; system proxy restored by the
│                            watcher within a second
├─ POST /api/reconnect     → Manager.Rotate(): teardown + endpoint sweep
│                            on demand
├─ GET  /api/trace         → on-demand /cdn-cgi/trace; 400 when not
│                            connected
├─ watchLoop()             → 1 s: refresh the exit trace while connected
│                            (3 s cadence), clear it on idle, flip the
│                            system proxy on while a session is active
│                            (10 s retry on failures) and restore it when
│                            nothing is active
└─ expiryLoop()            → 60 s background refresh of the registration
                             expiry
```
