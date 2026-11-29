// Package proxy exposes the tunnel as local loopback proxies: an HTTP/1.1
// proxy with CONNECT (what browsers use for HTTPS) and a minimal SOCKS5
// proxy (what most other tools expect). Both dial through the tunnel.
//
// Dialing (0.2.0): the per-attempt budget is 8 s (was 15 — the field logs
// showed browsers giving up long before we did), and a CONNECT that fails
// fast (instant reset, negative-cache DNS) is retried once, absorbing the
// short loss bursts that made 0.3.0 feel like coin-flipping.
//
// Domestic bypass (0.2.0): when the Direct dialer and Bypass predicate are
// set, hosts on the embedded domestic list (internal/cnsites) skip the
// tunnel entirely and dial straight out the local network — 360 updates,
// ad trackers and CN CDNs stop burning tunnel bandwidth and failing on
// the lossy path. Every bypass decision is logged (throttled per host).
//
// Logging: every proxied connection is accounted — target, dial duration,
// bytes both ways, and the exact error when a dial fails. Successful
// connections close with one INFO line; dial failures log immediately at
// WARN. URLs are truncated (0.3.0 logged 400-character ad URLs verbatim)
// and handler goroutines recover panics so one bad connection can never
// take the process down.
package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"twilight/internal/cnsites"
	"twilight/internal/logx"
)

// DialFunc opens connections. network is "tcp".
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

const (
	dialTimeout       = 8 * time.Second // per-attempt tunnel dial budget
	retryFastFailHold = 4 * time.Second // retry only if the first try failed faster than this
	directTimeout     = 6 * time.Second // bypassed (domestic) direct dial
	maxLoggedURL      = 120             // truncate logged URLs — no 400-char ad beacons
	bypassLogEvery    = 5 * time.Minute // per-host bypass log throttle
)

// bypassLog throttles "host went direct" lines.
var (
	bypassMu      sync.Mutex
	bypassLastLog = map[string]time.Time{}
)

// DirectTimeout is the dial budget used for bypassed (direct) hosts;
// main.go's direct dialer uses it.
func DirectTimeout() time.Duration { return directTimeout }

// countReader counts bytes flowing through one direction of a relay.
type countReader struct {
	r io.Reader
	n *int64
}

func (cr countReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	*cr.n += int64(n)
	return n, err
}

// pipe shuttles bytes both ways; closing either side ends both copies.
// It returns the byte totals: a→b (client payload out) and b→a (remote
// payload back to the client).
func pipe(a, b net.Conn) (out, in int64) {
	errc := make(chan error, 1)
	go func() {
		_, err := io.Copy(b, countReader{r: a, n: &out})
		_ = a.Close()
		errc <- err
	}()
	_, _ = io.Copy(a, countReader{r: b, n: &in})
	_ = a.Close()
	_ = b.Close()
	<-errc // both sides closed above, so the goroutine always exits
	return out, in
}

// guard runs one connection handler with panic recovery — a panic in a
// handler would otherwise abort the whole process (Go kills the program
// on any unrecovered panic, in any goroutine).
func guard(label string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			logx.Errorf("proxy: panic in %s handler: %v\n%s", label, r, debug.Stack())
		}
	}()
	fn()
}

// close502 answers the client with a plain-text Bad Gateway explaining
// what went wrong; browsers show it for failed page loads, curl prints it.
func close502(client net.Conn, reason string) {
	body := "twilight: " + reason + "\r\n"
	fmt.Fprintf(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
}

// trimURL shortens a URL for logging.
func trimURL(s string) string {
	if i := indexByte(s, '?'); i > 0 && i <= maxLoggedURL {
		s = s[:i] + "?…"
	}
	if len(s) > maxLoggedURL {
		s = s[:maxLoggedURL] + "…"
	}
	return s
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// stripPort removes the port from a CONNECT host ("example.com:443",
// "[::1]:443") or a bare bracketed IPv6.
func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}
	return host
}

// ---- HTTP proxy --------------------------------------------------------

// HTTPProxy is a loopback HTTP/1.1 proxy with CONNECT support. When
// Direct and Bypass are set, bypassed hosts dial the local network
// instead of the tunnel.
type HTTPProxy struct {
	Dial   DialFunc // through the tunnel
	Direct DialFunc // straight out the local network (optional)
	Bypass func(host string) bool
}

// NewHTTPProxy returns a proxy dialing through d.
func NewHTTPProxy(d DialFunc) *HTTPProxy { return &HTTPProxy{Dial: d} }

// Serve accepts connections until the listener fails.
func (p *HTTPProxy) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go guard("http", func() {
			defer c.Close()
			p.handle(c)
		})
	}
}

func (p *HTTPProxy) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		logx.Debugf("proxy: http: unreadable request from %s: %v", c.RemoteAddr(), err)
		return
	}
	if req.Method == http.MethodConnect {
		p.connect(c, req.Host)
		return
	}
	p.forward(c, req)
}

// route returns the dialer for a target host plus a label for the logs.
func (p *HTTPProxy) route(host string) (DialFunc, string, time.Duration) {
	hostOnly := stripPort(host)
	if p.Bypass != nil && p.Direct != nil && p.Bypass(hostOnly) {
		cnsites.NoteHit()
		bypassMu.Lock()
		if time.Since(bypassLastLog[hostOnly]) >= bypassLogEvery {
			bypassLastLog[hostOnly] = time.Now()
			bypassMu.Unlock()
			logx.Infof("proxy: %s → direct connection (domestic bypass)", hostOnly)
		} else {
			bypassMu.Unlock()
		}
		return p.Direct, "direct", directTimeout
	}
	return p.Dial, "tunnel", dialTimeout
}

// connect serves a CONNECT request (all browser HTTPS goes through here),
// with one retry for fast failures.
func (p *HTTPProxy) connect(client net.Conn, host string) {
	start := time.Now()
	dial, mode, budget := p.route(host)

	var up net.Conn
	var err error
	for attempt := 1; attempt <= 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		up, err = dial(ctx, "tcp", host)
		cancel()
		if err == nil {
			break
		}
		fast := time.Since(start) < retryFastFailHold
		if attempt == 1 && fast {
			logx.Debugf("proxy: CONNECT %s failed fast (%.1fs, %v) — retrying once", host, time.Since(start).Seconds(), err)
			continue
		}
		break
	}
	if err != nil {
		logx.Warnf("proxy: CONNECT %s failed after %.1fs (%s): %v", host, time.Since(start).Seconds(), mode, err)
		close502(client, "cannot open "+host+" through the tunnel: "+err.Error())
		return
	}
	logx.Debugf("proxy: CONNECT %s established (%s dial in %.1fs)", host, mode, time.Since(start).Seconds())
	fmt.Fprintf(client, "HTTP/1.1 200 Connection established\r\n\r\n")
	sent, received := pipe(client, up)
	logx.Infof("proxy: CONNECT %s closed after %.1fs — %s received, %s sent (%s)",
		host, time.Since(start).Seconds(), logx.HumanBytes(received), logx.HumanBytes(sent), mode)
}

// forward serves plain absolute-URI HTTP requests (rare from modern
// browsers but expected of every HTTP proxy).
func (p *HTTPProxy) forward(client net.Conn, req *http.Request) {
	routeHost := req.URL.Host
	hc := &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if routeHost != "" {
					dial, _, budget := p.route(routeHost)
					dctx, cancel := context.WithTimeout(ctx, budget)
					defer cancel()
					return dial(dctx, network, addr)
				}
				return p.Dial(ctx, network, addr)
			},
		},
	}
	req.RequestURI = "" // http.Client rejects inbound-style URIs
	resp, err := hc.Do(req)
	if err != nil {
		logx.Warnf("proxy: HTTP %s %s failed: %v", req.Method, trimURL(req.URL.String()), err)
		close502(client, "request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()
	logx.Infof("proxy: HTTP %s %s → %d", req.Method, trimURL(req.URL.String()), resp.StatusCode)
	_ = resp.Write(client)
}

// ---- SOCKS5 proxy ------------------------------------------------------

// SOCKS5Proxy is a loopback SOCKS5 proxy: no auth, CONNECT command.
// Direct/Bypass behave exactly like on HTTPProxy.
type SOCKS5Proxy struct {
	Dial   DialFunc
	Direct DialFunc
	Bypass func(host string) bool
}

// NewSOCKS5 returns a SOCKS5 proxy dialing through d.
func NewSOCKS5(d DialFunc) *SOCKS5Proxy { return &SOCKS5Proxy{Dial: d} }

// Serve accepts connections until the listener fails.
func (p *SOCKS5Proxy) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go guard("socks5", func() {
			defer c.Close()
			p.handle(c)
		})
	}
}

func (p *SOCKS5Proxy) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)

	// Greeting: VER NMETHODS METHODS — accept "no authentication".
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}

	// Request: VER CMD RSV ATYP ADDR PORT — CONNECT only.
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 5 {
		return
	}
	if head[1] != 1 { // not CONNECT
		logx.Debugf("proxy: socks5: non-CONNECT command %d rejected from %s", head[1], c.RemoteAddr())
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	host, err := readAddr(br, head[3])
	if err != nil {
		logx.Debugf("proxy: socks5: malformed address from %s: %v", c.RemoteAddr(), err)
		_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(br, port); err != nil {
		return
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", binary.BigEndian.Uint16(port)))

	start := time.Now()
	dial, mode, budget := p.route(host)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	up, err := dial(ctx, "tcp", addr)
	cancel()
	if err != nil {
		logx.Warnf("proxy: SOCKS5 %s failed after %.1fs (%s): %v", addr, time.Since(start).Seconds(), mode, err)
		_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	// Success reply: BND.ADDR/BND.PORT are irrelevant for the client here.
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	sent, received := pipe(c, up)
	logx.Infof("proxy: SOCKS5 %s closed after %.1fs — %s received, %s sent (%s)",
		addr, time.Since(start).Seconds(), logx.HumanBytes(received), logx.HumanBytes(sent), mode)
}

// route is HTTPProxy.route shared with SOCKS5.
func (p *SOCKS5Proxy) route(host string) (DialFunc, string, time.Duration) {
	hostOnly := stripPort(host)
	if p.Bypass != nil && p.Direct != nil && p.Bypass(hostOnly) {
		cnsites.NoteHit()
		bypassMu.Lock()
		if time.Since(bypassLastLog[hostOnly]) >= bypassLogEvery {
			bypassLastLog[hostOnly] = time.Now()
			bypassMu.Unlock()
			logx.Infof("proxy: %s → direct connection (domestic bypass)", hostOnly)
		} else {
			bypassMu.Unlock()
		}
		return p.Direct, "direct", directTimeout
	}
	return p.Dial, "tunnel", dialTimeout
}

// readAddr parses the ATYP/ADDR fields of a SOCKS5 request.
func readAddr(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 3: // domain
		n := make([]byte, 1)
		if _, err := io.ReadFull(br, n); err != nil {
			return "", err
		}
		d := make([]byte, n[0])
		if _, err := io.ReadFull(br, d); err != nil {
			return "", err
		}
		return string(d), nil
	case 4: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	default:
		return "", fmt.Errorf("unsupported ATYP %d", atyp)
	}
}
