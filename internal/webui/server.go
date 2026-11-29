// Package webui serves the embedded single-file UI plus the local JSON API
// the page talks to. Binds to loopback only; nothing here is exposed to
// the network.
//
// Stabilization note (0.2.0): the Windows system proxy now follows the
// whole connect *session* — probing, reconnecting, failed-and-retrying —
// and drops only on a real disconnect. Flipping it off during every
// reconnect made the browser fall back to the direct (often censored)
// path mid-session and re-negotiate everything when the tunnel returned;
// keeping it on turns tunnel outages into instant 502s that browsers
// retry on their own, with nothing to reconfigure when the tunnel is
// back. Exit traces still refresh in the background; a Reconnect endpoint
// lets the user sweep endpoints on demand without touching the console.
//
// 0.3.0: the UI streams the log — /api/logs serves the in-memory ring
// buffer incrementally (fetch everything after a sequence number) and
// /api/logs/file serves the full twilight.log for download. The status
// payload carries the actual proxy addresses (they can shift to fallback
// ports at startup), so the page never lies about where to point a
// browser or a SOCKS client.
//
// 0.2.0 field-log round: /api/status also reports the DNS resolver's
// health counters (how many lookups went via UDP / DoH / TCP / cache and
// how many failed) and the domestic-bypass toggle + hit counter;
// /api/settings flips the toggle.
package webui

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"twilight/internal/cnsites"
	"twilight/internal/config"
	"twilight/internal/logx"
	"twilight/internal/registrar"
	"twilight/internal/resolver"
	"twilight/internal/settings"
	"twilight/internal/tunnel"
)

//go:embed index.html
var indexHTML []byte

// Ports the app listens on by default, loopback only. When one is taken
// by another program, cmdServe falls back to the next port and the UI
// reports the actual addresses via /api/status.
const (
	UIPortDefault    = "127.0.0.1:9090"
	HTTPPortDefault  = "127.0.0.1:8080"
	SOCKSPortDefault = "127.0.0.1:1080"

	watchInterval  = time.Second     // phase watcher cadence
	traceEvery     = 3 * time.Second // exit-trace refresh while connected
	expiryInterval = time.Minute     // registration expiry refresh
	sysRetryEvery  = 10 * time.Second
)

// Server wires the tunnel manager, identity store, settings and
// system-proxy state into HTTP handlers.
type Server struct {
	dataDir   string
	mgr       *tunnel.Manager
	store     *settings.Store
	httpAddr  string // actual loopback address of the HTTP proxy
	socksAddr string // actual loopback address of the SOCKS5 proxy

	onConnect    func() (string, error) // toggles system proxy; returns (note, err)
	onDisconnect func()

	mu          sync.Mutex
	trace       *tunnel.Trace
	traceAt     time.Time
	expires     string
	connectNote string
	sysOn       bool      // system proxy actually enabled by us
	sysTried    bool      // an enable attempt was made in this session
	sysLastTry  time.Time // last enable attempt (rate-limits retries)
}

// New builds the UI server and starts the background loops.
func New(dataDir string, mgr *tunnel.Manager, store *settings.Store, httpAddr, socksAddr string,
	onConnect func() (string, error), onDisconnect func()) *Server {
	s := &Server{dataDir: dataDir, mgr: mgr, store: store, httpAddr: httpAddr, socksAddr: socksAddr,
		onConnect: onConnect, onDisconnect: onDisconnect}
	go s.watchLoop()
	go s.expiryLoop()
	return s
}

// Handler returns the HTTP routing table.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/register", s.handleRegister)
	mux.HandleFunc("/api/connect", s.handleConnect)
	mux.HandleFunc("/api/disconnect", s.handleDisconnect)
	mux.HandleFunc("/api/reconnect", s.handleReconnect)
	mux.HandleFunc("/api/trace", s.handleTrace)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/logs/file", s.handleLogFile)
	mux.HandleFunc("/api/settings", s.handleSettings)
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

type statusJSON struct {
	Registered bool          `json:"registered"`
	Active     bool          `json:"active"`
	Phase      string        `json:"phase,omitempty"`
	Handshake  bool          `json:"handshake"`
	Endpoint   string        `json:"endpoint,omitempty"`
	UptimeS    float64       `json:"uptime_s"`
	HsAgeS     float64       `json:"hs_age_s"`
	RxBytes    int64         `json:"rx_bytes"`
	TxBytes    int64         `json:"tx_bytes"`
	Error      string        `json:"error,omitempty"`
	Exit       *tunnel.Trace `json:"exit,omitempty"`
	HTTPProxy  string        `json:"http_proxy"`
	SOCKS5     string        `json:"socks5"`
	SysProxy   struct {
		Enabled bool   `json:"enabled"`
		Note    string `json:"note,omitempty"`
		Addr    string `json:"addr"`
	} `json:"sysproxy"`
	DNS    resolver.Stats `json:"dns"`
	Bypass struct {
		Enabled bool  `json:"enabled"`
		Hits    int64 `json:"hits"`
	} `json:"bypass"`
	Expires string `json:"expires,omitempty"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	out := statusJSON{}
	st := s.mgr.Status()
	out.Registered = config.Exists(config.Path(s.dataDir))
	out.Active = st.Active
	out.Phase = string(st.Phase)
	out.Handshake = st.Handshake
	out.Endpoint = st.Endpoint
	out.UptimeS = st.UptimeS
	out.HsAgeS = st.HsAgeS
	out.RxBytes = st.RxBytes
	out.TxBytes = st.TxBytes
	out.Error = st.Error

	s.mu.Lock()
	out.SysProxy.Enabled = s.sysOn
	out.SysProxy.Addr = s.httpAddr
	out.SysProxy.Note = s.connectNote
	out.HTTPProxy = s.httpAddr
	out.SOCKS5 = s.socksAddr
	if s.trace != nil {
		out.Exit = s.trace
	}
	out.Expires = s.expires
	s.mu.Unlock()

	out.DNS = s.mgr.DNSStats()
	out.Bypass.Enabled = s.store.BypassCN()
	out.Bypass.Hits = cnsites.Count()

	writeJSON(w, out)
}

// handleSettings reads/writes the user preferences (currently the
// domestic-bypass toggle).
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var body struct {
		BypassCN *bool `json:"bypass_cn"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.BypassCN == nil {
		writeErr(w, http.StatusBadRequest, "expected {\"bypass_cn\": true|false}")
		return
	}
	s.store.SetBypassCN(*body.BypassCN)
	if *body.BypassCN {
		logx.Infof("ui: domestic bypass enabled — known CN hosts connect directly")
	} else {
		logx.Infof("ui: domestic bypass disabled — everything goes through the tunnel")
	}
	writeJSON(w, map[string]any{"ok": true, "bypass_cn": s.store.BypassCN()})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Force bool `json:"force"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	path := config.Path(s.dataDir)
	if config.Exists(path) && !body.Force {
		writeErr(w, http.StatusConflict, "already registered; use 'New identity' to replace")
		return
	}
	id, err := registrar.Register()
	if err != nil {
		logx.Warnf("ui: new identity request failed: %v", err)
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if err := config.Save(path, id); err != nil {
		logx.Errorf("ui: saving new identity failed: %v", err)
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	logx.Infof("ui: new identity created — device %s", id.DeviceID)
	s.mu.Lock()
	s.trace = nil
	s.expires = ""
	s.mu.Unlock()
	go s.refreshExpiry()
	writeJSON(w, map[string]any{"ok": true, "device_id": id.DeviceID})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	path := config.Path(s.dataDir)
	id, err := config.Load(path)
	if err != nil {
		logx.Warnf("ui: connect request refused: %v", err)
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.mgr.Connect(id); err != nil {
		logx.Warnf("ui: connect request refused: %v", err)
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	logx.Infof("ui: connect requested from the web UI")
	// The system proxy flips when the watcher sees the session active, so
	// it stays on through probing and reconnecting alike. The call returns
	// immediately; progress shows in the UI.
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	logx.Infof("ui: disconnect requested from the web UI")
	s.mgr.Disconnect()
	// The watcher restores the system proxy once no session is active
	// (within a second).
	writeJSON(w, map[string]any{"ok": true})
}

// handleReconnect tears the live session down and restarts the endpoint
// sweep — same engine as the automatic recovery, user-triggered.
func (s *Server) handleReconnect(w http.ResponseWriter, r *http.Request) {
	if err := s.mgr.Rotate(); err != nil {
		logx.Warnf("ui: reconnect request refused: %v", err)
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// handleLogs streams the in-memory ring buffer. With ?after=<seq> only
// lines newer than seq are returned (incremental polling); with ?all the
// entire buffer; otherwise the last few hundred lines. Response:
// {"seq": <newest>, "lines": [...]}.
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	var lines []string
	var newest int64
	if r.URL.Query().Get("all") != "" {
		lines = logx.Recent(0)
		_, newest = logx.Since(0)
	} else if after > 0 {
		lines, newest = logx.Since(after)
	} else {
		lines = logx.Recent(400)
		_, newest = logx.Since(0)
	}
	writeJSON(w, map[string]any{"seq": newest, "lines": lines})
}

// handleLogFile serves twilight.log itself, for download/attachment in a
// bug report.
func (s *Server) handleLogFile(w http.ResponseWriter, r *http.Request) {
	path := logx.Path()
	if path == "" {
		http.Error(w, "log file not active (console-only mode)", http.StatusNotFound)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="twilight.log"`)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request) {
	if !s.mgr.Status().Handshake {
		writeErr(w, http.StatusBadRequest, "tunnel is not connected")
		return
	}
	tr, err := s.mgr.Trace()
	if err != nil {
		logx.Debugf("ui: on-demand trace failed: %v", err)
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, tr)
}

// ---- background loops --------------------------------------------------

// watchLoop follows the tunnel session: refreshes the exit trace while it
// is useful, clears it when it is not, and drives the system proxy so it
// tracks the whole *session* rather than the phase — on while a connect
// session is active (probing, reconnecting, failed-and-retrying all
// included), off only when there is nothing active.
func (s *Server) watchLoop() {
	ticker := time.NewTicker(watchInterval)
	defer ticker.Stop()
	for range ticker.C {
		st := s.mgr.Status()
		active := st.Active && st.Phase != tunnel.PhaseIdle
		connected := st.Phase == tunnel.PhaseConnected

		s.mu.Lock()
		if st.Phase == tunnel.PhaseIdle {
			s.trace = nil
		}
		needTrace := connected && (s.trace == nil || time.Since(s.traceAt) >= traceEvery)
		sysOn := s.sysOn
		sysTried := s.sysTried
		retryOK := time.Since(s.sysLastTry) >= sysRetryEvery
		s.mu.Unlock()

		if needTrace {
			if tr, err := s.mgr.Trace(); err == nil {
				s.mu.Lock()
				s.trace = &tr
				s.traceAt = time.Now()
				s.mu.Unlock()
			} else {
				logx.Debugf("ui: exit trace refresh failed (keeping previous value): %v", err)
			}
		}

		switch {
		case active && !sysOn && (!sysTried || retryOK):
			note, err := s.onConnect() // on failure the note explains; tunnel unaffected
			s.mu.Lock()
			s.connectNote = note
			s.sysOn = err == nil
			s.sysTried = true
			s.sysLastTry = time.Now()
			s.mu.Unlock()
			if err != nil {
				logx.Warnf("ui: system proxy enable failed: %s", note)
			}
		case !active && (sysOn || sysTried):
			s.onDisconnect() // no-op if we never enabled anything
			s.mu.Lock()
			s.sysOn = false
			s.sysTried = false
			s.mu.Unlock()
		}
	}
}

// expiryLoop keeps the registration expiry cached so /api/status never
// waits on a Cloudflare API call (which can hang 20 s on blocked networks).
func (s *Server) expiryLoop() {
	s.refreshExpiry()
	ticker := time.NewTicker(expiryInterval)
	defer ticker.Stop()
	for range ticker.C {
		s.refreshExpiry()
	}
}

func (s *Server) refreshExpiry() {
	id, err := config.Load(config.Path(s.dataDir))
	if err != nil {
		return
	}
	st, err := registrar.DeviceStatus(id)
	if err != nil {
		logx.Debugf("ui: expiry refresh unavailable (keeping last known): %v", err)
		return
	}
	s.mu.Lock()
	s.expires = splitDate(st.Account.TTL)
	s.mu.Unlock()
}

func splitDate(ts string) string {
	for i := 0; i < len(ts); i++ {
		if ts[i] == 'T' {
			return ts[:i]
		}
	}
	return ts
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
