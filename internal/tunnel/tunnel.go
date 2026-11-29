// Package tunnel drives a userspace WireGuard session to Cloudflare WARP.
//
// The entire tunnel — WireGuard device plus a TCP/IP stack (gVisor
// netstack) — runs in-process: no virtual NIC, no routes, no admin rights.
// Consumers dial TCP through the tunnel via the DialFunc handed out by
// Manager.Dial; DNS names are resolved by the session resolver
// (internal/resolver), which races the netstack's UDP path against
// DNS-over-HTTPS over TCP inside the tunnel — see that package for why.
//
// Stabilization behavior (0.2.0):
//   - Connect sweeps endpoint *candidates* — the stored endpoint first,
//     then the API-nominated host across the WARP ports (2408/500/1701/
//     4500), then known WARP anycast fallback hosts — and remembers what
//     worked. Handshake progress is read straight from the device (the
//     same state `wg show` prints), so an endpoint is judged in ~1-2 s
//     and can never be misclassified by a blind TCP dial, and a candidate
//     is adopted only after a real TCP dial through it succeeds.
//   - While a sweep is running, the candidate's netstack is installed as
//     soon as it exists: browser requests flow the moment the endpoint
//     actually works, instead of waiting for the full adoption.
//   - The watchdog tears a live tunnel down on three consecutive failed
//     probes (a probe only counts when BOTH port 80 and 443 fail), on
//     four probe failures inside one minute (the recurring-degradation
//     pattern from the field logs: a dropout every ~12 s that never
//     crossed three *consecutive* misses), on a handshake older than
//     150 s, or on demand (Reconnect). Between probe failures the
//     WireGuard device keeps retrying its own handshake every few
//     seconds — if one lands, the probes go green again with zero
//     connection loss. Only real deaths trigger a rebuild, and a rebuild
//     costs ~2 s once the stored endpoint answers. The session generation
//     counter guarantees exactly one connect loop and one probe loop at
//     any time.
//   - The keepalive interval is 10 s (was 25): on lossy paths the shorter
//     cadence keeps NAT bindings and QoS flow state warm, so the tunnel
//     stops decaying between user requests.
//   - The system proxy (see webui) now stays on for the whole connect
//     session — probing, reconnecting and all — so the browser never
//     falls back to the direct (often censored) path mid-session; dial
//     failures inside a sweep return instantly as 502s and browsers
//     retry on their own.
//   - MTU is 1380: WireGuard adds up to 80 bytes per packet, so the old
//     1420 produced outer packets of 1480+ bytes — beyond the path MTU
//     of PPPoE lines, mobile CGNATs and stacked tunnels, where oversized
//     data packets are silently dropped (the "page loads once, reload
//     stalls" pattern). 1380 keeps outer packets ≤ 1460 bytes.
package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"twilight/internal/config"
	"twilight/internal/logx"
	"twilight/internal/resolver"
)

const (
	mtu = 1380

	probeIP      = "1.1.1.1" // lightweight liveness check through the tunnel
	probePort    = 80
	probeAltPort = 443 // second probe target: port 80 alone
	// false-strikes on lossy paths where
	// 443 gets through
	probeInterval = 2 * time.Second
	probeTimeout  = 3 * time.Second

	handshakePoll = 300 * time.Millisecond // IpcGet cadence while sweeping
	handshakeWait = 7 * time.Second        // per-candidate handshake budget
	verifyTimeout = 2500 * time.Millisecond
	verifyGap     = time.Second
	verifyTries   = 2

	deadStrikes     = 3                // consecutive failed probes before rebuilding
	strikeWindow    = 60 * time.Second // recurring-degradation detector window
	strikeWindowMax = 4                // ...this many strikes within the window
	// also triggers a rebuild (the 0.3.0
	// logs showed a dropout every ~12 s
	// that never crossed 3 *consecutive*)
	hsHardLimit     = 150 * time.Second // handshake older than this = path dead
	sweepRetryEvery = 15 * time.Second  // pause between full failed sweeps
	maxCandidates   = 12                // bound on one sweep's endpoint list

	traceTimeout = 5 * time.Second
	traceTries   = 2
)

// The WARP API nominates the anycast host and leaves the port to the
// client. 2408 is the default; 500/1701/4500 are the well-known
// alternatives. When the nominated host itself is unusable, these known
// WARP anycast addresses are the fallback (×2408/500 each, so a full
// sweep stays bounded by maxCandidates).
var (
	primaryPorts = []string{"2408", "500", "1701", "4500"}
	backupPorts  = []string{"2408", "500"}
	backupHosts  = []string{
		"162.159.193.5", "162.159.192.1", "162.159.193.1",
		"188.114.96.1", "188.114.97.1",
	}
)

// ErrNotConnected is returned by the dialer when no session is active.
var ErrNotConnected = errors.New("tunnel is not connected")

// DialFunc opens TCP connections through the active tunnel.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Phase is the coarse session state the UI renders.
type Phase string

const (
	PhaseIdle         Phase = "idle"         // not connected, nothing wanted
	PhaseProbing      Phase = "probing"      // sweeping endpoint candidates
	PhaseConnected    Phase = "connected"    // adopted: handshake + traffic verified
	PhaseReconnecting Phase = "reconnecting" // live tunnel went dead, sweeping again
	PhaseFailed       Phase = "failed"       // a full sweep failed; retrying later
)

// Status is the current session state.
type Status struct {
	Active    bool    `json:"active"` // a connect session is running (or wanted)
	Phase     Phase   `json:"phase"`
	Handshake bool    `json:"handshake"`          // traffic verified flowing
	Endpoint  string  `json:"endpoint,omitempty"` // endpoint currently tried / in use
	UptimeS   float64 `json:"uptime_s"`
	HsAgeS    float64 `json:"hs_age_s"` // seconds since the last WireGuard handshake (0 = unknown)
	RxBytes   int64   `json:"rx_bytes"` // tunnel traffic counters, from the device
	TxBytes   int64   `json:"tx_bytes"`
	Error     string  `json:"error,omitempty"`
}

// Trace is the Cloudflare edge view of the exit (/cdn-cgi/trace).
type Trace struct {
	IP   string `json:"ip"`
	Colo string `json:"colo"`
	Warp string `json:"warp"`
	Loc  string `json:"loc"`
}

// Manager owns at most one live session plus its connect/reconnect loop.
type Manager struct {
	mu      sync.Mutex
	dataDir string

	dev    *device.Device
	tunDev tun.Device
	tnet   *netstack.Net
	optim  *netstack.Net // candidate netstack served optimistically during a sweep

	started       time.Time
	handshake     bool
	stop          chan struct{}
	phase         Phase
	endpoint      string
	lastError     string
	wantConnected bool
	ident         *config.Identity
	strikes       int
	strikeTimes   []time.Time // recent strike timestamps (strikeWindow)
	gen           uint64      // session generation; bumped on every lifecycle change
	sweepOffset   int         // rotates candidate order after failed sweeps

	// Peer statistics refreshed by the watchdog (device.IpcGet).
	hsAt time.Time // last completed WireGuard handshake (zero = unknown)
	rx   int64
	tx   int64

	// res owns resolution (DoH over the tunnel + netstack UDP race,
	// single-flight cache) — see internal/resolver.
	res *resolver.Resolver
}

// NewManager returns an idle manager. dataDir is where the working
// endpoint is persisted (may be empty to skip persistence).
func NewManager(dataDir string) *Manager {
	m := &Manager{
		dataDir: dataDir,
	}
	m.res = resolver.New(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return m.dialAddr(ctx, network, addrHostPort(addr))
	})
	return m
}

// DNSStats exposes the resolver counters for the UI.
func (m *Manager) DNSStats() resolver.Stats { return m.res.Stats() }

// Connect starts the session: it brings up devices in the background and
// returns immediately. Progress is visible via Status; the handshake may
// take one or several endpoint candidates to succeed.
func (m *Manager) Connect(id *config.Identity) error {
	m.mu.Lock()
	if m.wantConnected || m.dev != nil {
		m.mu.Unlock()
		return errors.New("tunnel already active")
	}
	if host, _ := hostPort(id.EndpointV4); host == "" {
		m.mu.Unlock()
		return errors.New("identity has no usable endpoint")
	}
	stop := make(chan struct{})
	m.ident = id
	m.wantConnected = true
	m.phase = PhaseProbing
	m.endpoint = ""
	m.lastError = ""
	m.handshake = false
	m.strikes = 0
	m.sweepOffset = 0
	m.started = time.Now()
	m.hsAt = time.Time{}
	m.rx, m.tx = 0, 0
	m.stop = stop
	m.gen++
	gen := m.gen
	m.res.Reset()
	m.mu.Unlock()

	logx.Infof("tunnel: connect requested — sweeping endpoints starting from %s", id.EndpointV4)
	go m.connectLoop(id, stop, gen)
	return nil
}

// Disconnect tears down the session and stops the connect loop, if any.
func (m *Manager) Disconnect() {
	m.mu.Lock()
	dev := m.dev
	stop := m.stop
	hadSession := dev != nil
	up, rx, tx := time.Duration(0), m.rx, m.tx
	if hadSession {
		up = time.Since(m.started)
	}
	m.res.Reset()
	m.dev, m.tnet, m.tunDev, m.optim = nil, nil, nil, nil
	m.handshake = false
	m.strikes = 0
	m.stop = nil
	m.wantConnected = false
	m.ident = nil
	m.phase = PhaseIdle
	m.endpoint = ""
	m.lastError = ""
	m.hsAt = time.Time{}
	m.rx, m.tx = 0, 0
	m.gen++
	m.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	if dev != nil {
		dev.Close()
	}
	if hadSession {
		logx.Infof("tunnel: disconnected — session ran %.0fs, tunnel rx %s / tx %s",
			up.Seconds(), logx.HumanBytes(rx), logx.HumanBytes(tx))
	}
}

// Rotate tears down the live session (if any) and restarts the endpoint
// sweep on the same identity — the engine behind the UI's Reconnect
// button. Useful when the current anycast site degrades without dying
// outright.
func (m *Manager) Rotate() error {
	m.mu.Lock()
	if !m.wantConnected {
		m.mu.Unlock()
		return errors.New("tunnel is not active")
	}
	id := m.ident
	stop := m.stop
	dev := m.dev
	m.dev, m.tnet, m.tunDev, m.optim = nil, nil, nil, nil
	m.handshake = false
	m.strikes = 0
	m.hsAt = time.Time{}
	m.rx, m.tx = 0, 0
	m.phase = PhaseReconnecting
	m.endpoint = ""
	m.lastError = "reconnect requested — sweeping endpoints"
	m.gen++
	gen := m.gen
	m.mu.Unlock()
	logx.Infof("tunnel: manual reconnect requested — sweeping endpoints again")
	if dev != nil {
		dev.Close()
	}
	go m.connectLoop(id, stop, gen)
	return nil
}

// Status snapshots the session state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Status{
		Active:    m.wantConnected,
		Phase:     m.phase,
		Handshake: m.handshake,
		Endpoint:  m.endpoint,
		Error:     m.lastError,
		RxBytes:   m.rx,
		TxBytes:   m.tx,
	}
	if m.dev != nil {
		s.UptimeS = time.Since(m.started).Seconds()
	}
	if !m.hsAt.IsZero() {
		s.HsAgeS = time.Since(m.hsAt).Seconds()
	}
	return s
}

// Dial returns a dialer through the currently active tunnel, with hostname
// resolution inside the tunnel backed by a retrying, single-flight cache.
func (m *Manager) Dial() DialFunc {
	return m.dialContext
}

// Trace fetches /cdn-cgi/trace from Cloudflare through the tunnel, with a
// bounded retry — a single lost packet must not blank the exit line.
func (m *Manager) Trace() (Trace, error) {
	var tr Trace
	var lastErr error
	for i := 0; i < traceTries; i++ {
		if i > 0 {
			select {
			case <-time.After(time.Second):
			}
		}
		tr, lastErr = m.traceOnce()
		if lastErr == nil {
			logx.Debugf("tunnel: trace ok — exit %s, colo %s, warp=%s", tr.IP, tr.Colo, tr.Warp)
			return tr, nil
		}
		logx.Debugf("tunnel: trace attempt %d/%d failed: %v", i+1, traceTries, lastErr)
	}
	return tr, lastErr
}

func (m *Manager) traceOnce() (Trace, error) {
	var tr Trace
	dial := m.Dial()
	ctx, cancel := context.WithTimeout(context.Background(), traceTimeout)
	defer cancel()
	client := &http.Client{
		Timeout: traceTimeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				return dial(ctx, "tcp", addr)
			},
		},
	}
	resp, err := client.Get("http://" + probeIP + "/cdn-cgi/trace")
	if err != nil {
		return tr, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil && len(raw) == 0 {
		return tr, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		switch k {
		case "ip":
			tr.IP = v
		case "colo":
			tr.Colo = v
		case "warp":
			tr.Warp = v
		case "loc":
			tr.Loc = v
		}
	}
	if tr.IP == "" || tr.Colo == "" {
		return tr, errors.New("trace incomplete (missing ip/colo)")
	}
	return tr, nil
}

// ---- session machinery -------------------------------------------------

func (m *Manager) stopped(stop chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// stale reports whether the session generation has moved on (Disconnect,
// Rotate or a watchdog rebuild superseded this goroutine).
func (m *Manager) stale(gen uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen != gen
}

// set records progress while a connect session is live.
func (m *Manager) setGen(gen uint64, phase Phase, ep, errStr string) {
	m.mu.Lock()
	if m.gen == gen && m.wantConnected {
		m.phase = phase
		m.endpoint = ep
		m.lastError = errStr
	}
	m.mu.Unlock()
}

// connectLoop sweeps endpoint candidates until one handshakes *and*
// carries traffic; after a full failed sweep it waits and starts over,
// forever, until the session stops. A dead live tunnel re-enters here via
// the watchdog with a bumped generation. Every step is logged — the sweep
// timeline in twilight.log is the primary diagnostic for "won't connect"
// reports.
func (m *Manager) connectLoop(id *config.Identity, stop chan struct{}, gen uint64) {
	defer func() {
		if r := recover(); r != nil {
			logx.Errorf("tunnel: panic in connect loop: %v\n%s", r, debug.Stack())
		}
	}()
	for {
		if m.stopped(stop) || m.stale(gen) {
			return
		}
		cands := m.candidates(id)
		if len(cands) == 0 {
			logx.Errorf("tunnel: no endpoint candidates available — identity endpoint %q unusable", id.EndpointV4)
			m.setGen(gen, PhaseFailed, "", "no endpoint candidates for "+id.EndpointV4)
			select {
			case <-stop:
				return
			case <-time.After(sweepRetryEvery):
			}
			continue
		}
		logx.Infof("tunnel: sweeping %d endpoint candidates (first: %s)", len(cands), cands[0])
		for i, ep := range cands {
			if m.stopped(stop) || m.stale(gen) {
				return
			}
			m.setGen(gen, PhaseProbing, ep, "")
			logx.Infof("tunnel: trying %s (candidate %d/%d)", ep, i+1, len(cands))
			dev, tunDev, tnet, err := m.bringUp(id, ep)
			if err != nil {
				logx.Warnf("tunnel: cannot start %s: %v", ep, err)
				m.setGen(gen, PhaseProbing, ep, fmt.Sprintf("start %s: %v", ep, err))
				continue
			}
			logx.Debugf("tunnel: device up on %s — waiting for handshake (budget %s)", ep, handshakeWait)
			m.installCandidate(gen, tunDev, tnet)
			hsStart := time.Now()
			if m.awaitHandshake(dev, stop) {
				logx.Infof("tunnel: handshake completed on %s after %.1fs", ep, time.Since(hsStart).Seconds())
				if m.verifyTraffic(tnet, stop) {
					if !m.adopt(dev, tunDev, tnet, ep, gen) {
						dev.Close() // superseded mid-adopt
						return
					}
					logx.Infof("tunnel: CONNECTED via %s (candidate %d/%d verified)", ep, i+1, len(cands))
					m.persistEndpoint(ep)
					return
				}
				logx.Warnf("tunnel: %s handshakes but drops data packets — trying next candidate", ep)
			} else {
				logx.Debugf("tunnel: no handshake on %s within %s — next candidate", ep, handshakeWait)
			}
			dev.Close()
			m.removeCandidate(tnet)
			m.setGen(gen, PhaseProbing, "", "no handshake on "+ep)
		}
		if m.stopped(stop) || m.stale(gen) {
			return
		}
		m.mu.Lock()
		m.sweepOffset++
		m.mu.Unlock()
		m.setGen(gen, PhaseFailed, "",
			"handshake failed on every endpoint candidate (2408/500/1701/4500 plus fallback hosts) — the network may be blocking WARP UDP; retrying automatically")
		logx.Errorf("tunnel: handshake failed on all %d candidates — network may be blocking WARP UDP; retrying sweep in %s", len(cands), sweepRetryEvery)
		select {
		case <-stop:
			return
		case <-time.After(sweepRetryEvery):
		}
	}
}

// candidates builds the ordered endpoint list for a sweep: the stored
// (persisted) endpoint first, then the nominated host across the primary
// ports, then the known fallback hosts. After failed sweeps the list
// rotates by sweepOffset so retries do not always burn the budget on the
// same first candidates.
func (m *Manager) candidates(id *config.Identity) []string {
	host, stored := hostPort(id.EndpointV4)
	var out []string
	seen := map[string]bool{}
	add := func(h, p string) {
		ep := net.JoinHostPort(h, p)
		if !seen[ep] && len(out) < maxCandidates {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	if stored != "" && stored != "0" {
		add(host, stored)
	}
	for _, p := range primaryPorts {
		add(host, p)
	}
	for _, bh := range backupHosts {
		if bh != host {
			for _, p := range backupPorts {
				add(bh, p)
			}
		}
	}
	m.mu.Lock()
	off := 0
	if len(out) > 0 {
		off = m.sweepOffset % len(out)
	}
	m.mu.Unlock()
	if off > 0 {
		out = append(out[off:], out[:off]...)
	}
	return out
}

// installCandidate serves traffic optimistically during a sweep: the
// candidate's netstack becomes the dial target as soon as it exists, so
// browsers get through the moment the endpoint actually works instead of
// waiting for adoption. Nothing is installed while a session is live.
func (m *Manager) installCandidate(gen uint64, tunDev tun.Device, tnet *netstack.Net) {
	m.mu.Lock()
	if m.gen == gen && m.tnet == nil {
		m.optim = tnet
		m.tnet = tnet
		m.tunDev = tunDev
	}
	m.mu.Unlock()
}

// removeCandidate uninstalls a candidate that failed its sweep.
func (m *Manager) removeCandidate(tnet *netstack.Net) {
	m.mu.Lock()
	if m.optim == tnet {
		m.optim = nil
		if m.tnet == tnet {
			m.tnet = nil
			m.tunDev = nil
		}
	}
	m.mu.Unlock()
}

// bringUp builds one WireGuard device over a fresh netstack for ep.
func (m *Manager) bringUp(id *config.Identity, ep string) (*device.Device, tun.Device, *netstack.Net, error) {
	localAddrs, err := tunnelAddresses(id)
	if err != nil {
		return nil, nil, nil, err
	}
	dnsAddrs, err := parseAddrs(id.DNS, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if err != nil {
		return nil, nil, nil, err
	}
	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create netstack: %w", err)
	}
	// Route the WireGuard device's own logs (handshake retries, bind
	// errors, keepalive warnings) into Twilight's log system: Verbose
	// → DEBUG, Error → ERROR. Without this, a failing handshake is
	// invisible to both the user and the log file.
	logger := &device.Logger{
		Verbosef: logx.Verbosef,
		Errorf:   logx.Errorf,
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	if err := applyConfig(dev, id, ep); err != nil {
		dev.Close()
		return nil, nil, nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, nil, fmt.Errorf("bring up device: %w", err)
	}
	logx.Debugf("tunnel: device up — endpoint %s, mtu %d, local %s", ep, mtu, localAddrs[0])
	return dev, tunDev, tnet, nil
}

// awaitHandshake polls the device's handshake state (the same data `wg
// show` prints, via IpcGet) until it completes or the per-candidate budget
// runs out. Reading the device directly cannot misclassify an endpoint
// whose handshake landed between two probe rounds, and the device's own
// handshake retries (every 5 s) are covered by the budget.
func (m *Manager) awaitHandshake(dev *device.Device, stop chan struct{}) bool {
	deadline := time.Now().Add(handshakeWait)
	for time.Now().Before(deadline) {
		if m.stopped(stop) {
			return false
		}
		if age, _, _, err := peerStats(dev); err == nil && age >= 0 {
			return true
		}
		select {
		case <-stop:
			return false
		case <-time.After(handshakePoll):
		}
	}
	return false
}

// verifyTraffic dials the probe address through the candidate stack: a
// handshake can complete while the endpoint still drops data packets
// (overloaded anycast sites do exactly that), and such a candidate must
// not be adopted or persisted as "working".
func (m *Manager) verifyTraffic(tnet *netstack.Net, stop chan struct{}) bool {
	ap := netip.AddrPortFrom(netip.MustParseAddr(probeIP), probePort)
	for i := 0; i < verifyTries; i++ {
		if m.stopped(stop) {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), verifyTimeout)
		c, err := tnet.DialContextTCPAddrPort(ctx, ap)
		cancel()
		if c != nil {
			c.Close()
		}
		if err == nil {
			return true
		}
		select {
		case <-stop:
			return false
		case <-time.After(verifyGap):
		}
	}
	return false
}

// adopt installs a verified device as the live session.
func (m *Manager) adopt(dev *device.Device, tunDev tun.Device, tnet *netstack.Net, ep string, gen uint64) bool {
	m.mu.Lock()
	superseded := m.gen != gen
	if !superseded {
		m.dev = dev
		m.tunDev = tunDev
		m.tnet = tnet
		m.optim = nil
		m.started = time.Now()
		m.handshake = true
		m.strikes = 0
		m.phase = PhaseConnected
		m.endpoint = ep
		m.lastError = ""
		m.hsAt = time.Now()
		m.rx, m.tx = 0, 0
		m.strikeTimes = m.strikeTimes[:0]
		m.res.Reset()
	}
	m.mu.Unlock()
	if superseded {
		return false
	}
	go m.pollLoop(gen)
	return true
}

// pollLoop runs the liveness watchdog until the generation is superseded.
func (m *Manager) pollLoop(gen uint64) {
	defer func() {
		if r := recover(); r != nil {
			logx.Errorf("tunnel: panic in watchdog: %v\n%s", r, debug.Stack())
		}
	}()
	ticker := time.NewTicker(probeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if !m.tick(gen) {
				return
			}
		}
	}
}

// tick runs one watchdog step and reports whether the generation is still
// current. The teardown conditions are ranked so a transient stall never
// rebuilds, but a dead path cannot hide:
//   - three consecutive failed probes (~15 s of black hole). Between probe
//     failures the WireGuard device is already retrying its own handshake
//     every few seconds (the probes themselves count as traffic); if one
//     of those retries lands, the probes go green again and *nothing* is
//     torn down — no connection loss at all.
//   - a handshake older than 150 s: keepalive-driven rekey refreshes the
//     handshake about every two minutes on a healthy path, so an older one
//     means the UDP path is dead and WireGuard cannot fix it alone.
//
// A rebuild re-enters the sweep with the stored endpoint first, which
// typically re-handshakes within ~2 s.
func (m *Manager) tick(gen uint64) bool {
	m.mu.Lock()
	if m.gen != gen {
		m.mu.Unlock()
		return false
	}
	dev := m.dev
	tnet := m.tnet
	m.mu.Unlock()

	// 1. Refresh peer statistics (handshake age, byte counters).
	if dev != nil {
		hsAge, rx, tx, err := peerStats(dev)
		m.mu.Lock()
		if m.gen == gen && err == nil {
			if hsAge >= 0 {
				m.hsAt = time.Now().Add(-hsAge)
			}
			m.rx, m.tx = rx, tx
		}
		m.mu.Unlock()
	}

	// 2. Probe the data path with a real TCP dial. Port 80 is the
	// primary target; port 443 is the fallback before a strike is
	// counted — on lossy paths one of the two ports often gets
	// through while the other is dropped, and a false strike here
	// would age toward a needless rebuild.
	probeErr := error(nil)
	if tnet != nil {
		ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
		c, err := tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(netip.MustParseAddr(probeIP), probePort))
		cancel()
		if c != nil {
			c.Close()
		}
		probeErr = err
		if probeErr != nil {
			ctx2, cancel2 := context.WithTimeout(context.Background(), probeTimeout)
			c2, err2 := tnet.DialContextTCPAddrPort(ctx2, netip.AddrPortFrom(netip.MustParseAddr(probeIP), probeAltPort))
			cancel2()
			if c2 != nil {
				c2.Close()
			}
			if err2 == nil {
				probeErr = nil
				logx.Debugf("tunnel: probe on %d failed but %d works — counting as alive", probePort, probeAltPort)
			} else {
				probeErr = err
			}
		}
	}

	m.mu.Lock()
	if m.gen != gen {
		m.mu.Unlock()
		return false
	}
	if probeErr == nil {
		if m.strikes > 0 {
			logx.Infof("tunnel: tunnel recovered after %d failed probe(s) — no reconnect needed", m.strikes)
			m.strikes = 0
		}
		if !m.handshake {
			m.handshake = true
			m.phase = PhaseConnected
			m.lastError = ""
		}
		m.mu.Unlock()
		return true
	}
	if !m.handshake {
		m.mu.Unlock()
		return true // a sweep is still working on this session
	}
	m.strikes++
	now := time.Now()
	m.strikeTimes = append(m.strikeTimes, now)
	pruned := m.strikeTimes[:0]
	windowStrikes := 0
	for _, t := range m.strikeTimes {
		if now.Sub(t) <= strikeWindow {
			pruned = append(pruned, t)
			windowStrikes++
		}
	}
	m.strikeTimes = pruned
	logx.Debugf("tunnel: probe failed %d/%d (window %d/%d) — %v", m.strikes, deadStrikes, windowStrikes, strikeWindowMax, probeErr)
	rebuild := m.strikes >= deadStrikes || windowStrikes >= strikeWindowMax || m.hsAgeLocked() > hsHardLimit
	if !rebuild {
		m.mu.Unlock()
		return true // transient; WireGuard may still self-heal in place
	}
	// Dead (or repeatedly degraded) tunnel: tear down and sweep again.
	reason := fmt.Sprintf("%d consecutive failed probes (%v)", m.strikes, probeErr)
	if windowStrikes >= strikeWindowMax && m.strikes < deadStrikes {
		reason = fmt.Sprintf("%d probe failures within %s — endpoint degraded", windowStrikes, strikeWindow)
	}
	if m.hsAgeLocked() > hsHardLimit {
		reason = fmt.Sprintf("handshake %0.fs old (limit %s)", m.hsAgeLocked().Seconds(), hsHardLimit)
	}
	id := m.ident
	stop := m.stop
	dev = m.dev
	m.dev, m.tnet, m.tunDev, m.optim = nil, nil, nil, nil
	m.handshake = false
	m.strikes = 0
	m.strikeTimes = m.strikeTimes[:0]
	m.hsAt = time.Time{}
	m.rx, m.tx = 0, 0
	m.res.Reset()
	m.phase = PhaseReconnecting
	m.endpoint = ""
	m.lastError = "connection dropped — reconnecting"
	m.gen++
	nextGen := m.gen
	m.mu.Unlock()

	logx.Warnf("tunnel: connection lost — %s; tearing down and sweeping endpoints again", reason)
	if dev != nil {
		dev.Close()
	}
	go m.connectLoop(id, stop, nextGen)
	return false
}

// hsAgeLocked returns the age of the last known handshake.
func (m *Manager) hsAgeLocked() time.Duration {
	if m.hsAt.IsZero() {
		return 0
	}
	return time.Since(m.hsAt)
}

// peerStats reads the peer line from the device via IpcGet — the same
// source `wg show` uses — and returns the handshake age (negative when no
// handshake has completed yet) plus the byte counters.
func peerStats(dev *device.Device) (hsAge time.Duration, rx, tx int64, err error) {
	hsAge = -1
	s, err := dev.IpcGet()
	if err != nil {
		return
	}
	for _, line := range strings.Split(s, "\n") {
		k, v, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		switch k {
		case "last_handshake_time_sec":
			if sec, perr := strconv.ParseInt(v, 10, 64); perr == nil && sec > 0 {
				hsAge = time.Since(time.Unix(sec, 0))
				if hsAge < 0 {
					hsAge = 0
				}
			}
		case "rx_bytes":
			rx, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			tx, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	return
}

// persistEndpoint rewrites the identity file with the endpoint that
// actually worked, so the next connect tries it first (best-effort).
func (m *Manager) persistEndpoint(ep string) {
	if m.dataDir == "" || ep == "" {
		return
	}
	path := config.Path(m.dataDir)
	id, err := config.Load(path)
	if err != nil || id.EndpointV4 == ep {
		return
	}
	id.EndpointV4 = ep
	if err := config.Save(path, id); err == nil {
		logx.Infof("tunnel: working endpoint saved: %s (future connects try it first)", ep)
	}
}

// ---- dialer ------------------------------------------------------------

// dialContext dials addr through the tunnel. Literal IPs dial directly;
// hostnames go through resolveHost (cache + single-flight, in-tunnel DNS).
func (m *Manager) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := parsePort(portStr)
	if err != nil {
		return nil, err
	}
	ap := netip.AddrPort{}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		ap = netip.AddrPortFrom(ip.Unmap(), port)
	} else {
		ip, err := m.resolveHost(ctx, host)
		if err != nil {
			return nil, err
		}
		ap = netip.AddrPortFrom(ip, port)
	}
	return m.dialAddr(ctx, network, ap)
}

func (m *Manager) dialAddr(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error) {
	m.mu.Lock()
	tnet := m.tnet
	m.mu.Unlock()
	if tnet == nil {
		return nil, ErrNotConnected
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return tnet.DialContextTCPAddrPort(ctx, ap)
	case "udp", "udp4", "udp6":
		return tnet.DialUDPAddrPort(netip.AddrPort{}, ap)
	}
	return nil, fmt.Errorf("unsupported network %q", network)
}

func parsePort(s string) (uint16, error) {
	var p int
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("bad port %q", s)
		}
		p = p*10 + int(s[i]-'0')
		if p > 65535 {
			return 0, fmt.Errorf("bad port %q", s)
		}
	}
	if p == 0 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	return uint16(p), nil
}

// ---- helpers -----------------------------------------------------------

// hostPort splits an endpoint into host and port, tolerating a missing
// port ("" port).
func hostPort(ep string) (string, string) {
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return ep, ""
	}
	return host, port
}

// applyConfig pushes the identity into the WireGuard device. IpcSet uses
// hex-encoded keys; the identity file stores base64 (WireGuard style).
func applyConfig(dev *device.Device, id *config.Identity, ep string) error {
	priv, err := decodeKey(id.PrivateKey)
	if err != nil {
		return fmt.Errorf("private key: %w", err)
	}
	peer, err := decodeKey(id.PeerPublicKey)
	if err != nil {
		return fmt.Errorf("peer public key: %w", err)
	}
	cfg := fmt.Sprintf(
		"private_key=%s\nlisten_port=0\n"+
			"public_key=%s\nendpoint=%s\npersistent_keepalive_interval=10\n"+
			"allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		hex.EncodeToString(priv), hex.EncodeToString(peer), ep)
	return dev.IpcSet(cfg)
}

func decodeKey(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("invalid base64 key (len %d)", len(raw))
	}
	return raw, nil
}

// tunnelAddresses returns the tunnel-local interface addresses. Only the
// first usable one (IPv4 from the identity) is configured: the netstack's
// resolver sorts IPv6 answers first, so configuring a v6 address would
// make every dual-stack dial try (and possibly hang on) v6 before v4.
func tunnelAddresses(id *config.Identity) ([]netip.Addr, error) {
	for _, s := range []string{id.AddressV4, id.AddressV6} {
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			return []netip.Addr{p.Addr()}, nil
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("address %q: %w", s, err)
		}
		return []netip.Addr{a}, nil
	}
	return nil, errors.New("identity has no interface address")
}

// parseAddrs parses address strings, falling back to def when none parse.
func parseAddrs(strs []string, def []netip.Addr) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range strs {
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Addr())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("address %q: %w", s, err)
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return def, nil
	}
	return out, nil
}
