// Package resolver is Twilight's DNS core — the fix for the dominant
// failure in the 0.3.0 field logs: every lookup died with
// "write udp 172.16.0.2 -> 1.0.0.1: i/o timeout", because the netstack's
// resolver only speaks UDP, and on a lossy path (cross-border UDP QoS)
// inner UDP packets through WireGuard are simply dropped — WireGuard has
// no retransmission, so a lost query is a lost lookup.
//
// This resolver sends the same DNS wire messages over three transports
// and races/falls back between them:
//
//	udp   — the netstack's own resolver (fastest when the path is good)
//	doh   — DNS-over-HTTPS to Cloudflare (1.1.1.1), TCP/TLS inside the
//	        tunnel: TCP retransmission makes it survive exactly the packet
//	        loss that kills UDP, and HTTP/2 keep-alive makes it one RTT
//	        per query after the first
//	tcp   — classic DNS-over-TCP to 1.1.1.1:53 (last resort)
//
// Per lookup: udp and Cloudflare DoH are raced (first answer wins and
// cancels the other); if both fail, DNS-over-TCP is tried in turn.
// Results go through a single-flight table (identical concurrent lookups
// coalesce into one query), a positive cache honouring the record TTL
// (capped), and a short negative cache so a dead domain cannot re-trigger
// a stampede.
//
// Everything stays inside the tunnel — the host's own resolver is never
// touched for tunneled domains, so no query leaks or gets poisoned
// locally.
package resolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"twilight/internal/logx"
)

// DialFunc opens a TCP connection through the tunnel.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// UDPLookup performs a lookup against the netstack's built-in resolver.
// It is handed in per call by the tunnel, because the netstack instance
// changes on every reconnect.
type UDPLookup func(ctx context.Context, host string) ([]string, error)

const (
	udpBudget = 2200 * time.Millisecond // UDP race arm
	dohBudget = 4500 * time.Millisecond // Cloudflare DoH race arm
	tcpBudget = 3500 * time.Millisecond // DNS-over-TCP fallback

	cacheMaxTTL = 300 * time.Second // cap on cached positive answers
	cacheMinTTL = 60 * time.Second  // floor (tiny-TTL records re-query too often)
	negativeTTL = 5 * time.Second
	warnEvery   = 30 * time.Second // per-host failure log throttle
)

// Stats are the counters the UI shows (DNS reliability at a glance).
type Stats struct {
	OK      int64  `json:"ok"`
	Fail    int64  `json:"fail"`
	UDP     int64  `json:"via_udp"`
	DoH     int64  `json:"via_doh"`
	TCP     int64  `json:"via_tcp"`
	Cache   int64  `json:"via_cache"`
	LastErr string `json:"last_error,omitempty"`
}

type entry struct {
	ip      netip.Addr
	err     error
	expires time.Time
}

type call struct {
	done chan struct{}
	ip   netip.Addr
	err  error
}

// Resolver owns the cache, single-flight table and DoH client.
type Resolver struct {
	dial DialFunc // TCP through the tunnel; set once by the tunnel

	mu       sync.Mutex
	cache    map[string]entry
	inflight map[string]*call
	warn     map[string]time.Time

	dohCF *http.Client // Cloudflare 1.1.1.1, built lazily
	once  sync.Once

	ok       atomic.Int64
	fail     atomic.Int64
	viaUDP   atomic.Int64
	viaDoH   atomic.Int64
	viaTCP   atomic.Int64
	viaCache atomic.Int64
	lastErr  atomic.Value // string
}

// New returns a resolver dialing through d (a tunnel TCP dialer).
func New(d DialFunc) *Resolver {
	return &Resolver{
		dial:     d,
		cache:    map[string]entry{},
		inflight: map[string]*call{},
		warn:     map[string]time.Time{},
	}
}

// Reset drops cached results (called when the session changes).
func (r *Resolver) Reset() {
	r.mu.Lock()
	r.cache = map[string]entry{}
	r.warn = map[string]time.Time{}
	r.mu.Unlock()
}

// Stats snapshots the counters.
func (r *Resolver) Stats() Stats {
	le, _ := r.lastErr.Load().(string)
	return Stats{
		OK:      r.ok.Load(),
		Fail:    r.fail.Load(),
		UDP:     r.viaUDP.Load(),
		DoH:     r.viaDoH.Load(),
		TCP:     r.viaTCP.Load(),
		Cache:   r.viaCache.Load(),
		LastErr: le,
	}
}

// Lookup resolves host to a dialable IPv4 address. udp is the netstack
// lookup (nil when no session exists yet). The caller's ctx bounds the
// whole lookup.
func (r *Resolver) Lookup(ctx context.Context, host string, udp UDPLookup) (netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")

	// 1. cache
	r.mu.Lock()
	if e, ok := r.cache[host]; ok && time.Now().Before(e.expires) {
		r.mu.Unlock()
		r.viaCache.Add(1)
		if e.err != nil {
			return netip.Addr{}, e.err
		}
		return e.ip, nil
	}
	// 2. single flight
	if c, ok := r.inflight[host]; ok {
		r.mu.Unlock()
		select {
		case <-c.done:
			if c.err != nil {
				return netip.Addr{}, c.err
			}
			return c.ip, nil
		case <-ctx.Done():
			return netip.Addr{}, ctx.Err()
		}
	}
	c := &call{done: make(chan struct{})}
	r.inflight[host] = c
	r.mu.Unlock()

	ip, ttl, err := r.lookupFresh(ctx, host, udp)

	r.mu.Lock()
	now := time.Now()
	if err != nil {
		// First failure per host logs at WARN; repeats within the
		// throttle window at DEBUG — the log stays readable when one
		// domain is requested by ten browser tabs.
		if time.Since(r.warn[host]) >= warnEvery {
			r.warn[host] = now
			logx.Warnf("dns: lookup %s failed (udp, doh and tcp all failed): %v", host, err)
		} else {
			logx.Debugf("dns: lookup %s failed again: %v", host, err)
		}
		r.cache[host] = entry{err: err, expires: now.Add(negativeTTL)}
	} else {
		d := time.Duration(ttl) * time.Second
		if d > cacheMaxTTL || d <= 0 {
			d = cacheMaxTTL
		}
		if d < cacheMinTTL {
			d = cacheMinTTL
		}
		r.cache[host] = entry{ip: ip, expires: now.Add(d)}
	}
	delete(r.inflight, host)
	r.mu.Unlock()
	close(c.done)
	c.ip, c.err = ip, err

	if err != nil {
		return netip.Addr{}, err
	}
	return ip, nil
}

// lookupFresh runs the race + fallback chain. Returns the address and the
// record TTL as reported by the winning answer.
func (r *Resolver) lookupFresh(ctx context.Context, host string, udp UDPLookup) (netip.Addr, uint32, error) {
	if r.dial == nil {
		return netip.Addr{}, 0, errors.New("dns: no tunnel dialer")
	}
	r.once.Do(r.buildClient)

	// Race: netstack UDP ∥ Cloudflare DoH. First success wins.
	type attempt struct {
		mode string
		ip   netip.Addr
		ttl  uint32
		err  error
	}
	ch := make(chan attempt, 2)
	armCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		a := attempt{mode: "udp"}
		if udp == nil {
			a.err = errors.New("no session")
		} else {
			uctx, ucancel := context.WithTimeout(armCtx, udpBudget)
			defer ucancel()
			addrs, uerr := udp(uctx, host)
			if uerr != nil {
				a.err = shortErr(uerr)
			} else {
				for _, s := range addrs {
					if p, perr := netip.ParseAddr(s); perr == nil && p.Is4() {
						a.ip = p.Unmap()
						break
					}
				}
				if !a.ip.IsValid() {
					a.err = errors.New("no A record (udp)")
				}
			}
		}
		ch <- a
	}()
	go func() {
		ip, ttl, err := r.dohQuery(armCtx, "https://1.1.1.1/dns-query", host, dohBudget)
		ch <- attempt{mode: "doh", ip: ip, ttl: ttl, err: err}
	}()

	var firstErr error
	for i := 0; i < 2; i++ {
		a := <-ch
		if a.err == nil {
			cancel()
			r.mark(a.mode, true)
			return a.ip, a.ttl, nil
		}
		if i == 0 {
			firstErr = fmt.Errorf("%s: %v", a.mode, a.err)
		} else {
			firstErr = fmt.Errorf("%v; %s: %v", firstErr, a.mode, a.err)
		}
	}

	// Both race arms failed — TCP-based last resort.
	ip, ttl, err := r.tcpQuery(ctx, host, tcpBudget)
	if err == nil {
		r.mark("tcp", true)
		return ip, ttl, nil
	}

	r.mark("", false)
	summary := fmt.Errorf("%v; tcp: %v", firstErr, err)
	r.lastErr.Store(truncate(summary.Error(), 180))
	return netip.Addr{}, 0, fmt.Errorf("resolve %s: %v", host, summary)
}

func (r *Resolver) mark(mode string, ok bool) {
	if ok {
		r.ok.Add(1)
		switch mode {
		case "udp":
			r.viaUDP.Add(1)
		case "doh":
			r.viaDoH.Add(1)
		case "tcp":
			r.viaTCP.Add(1)
		}
	} else {
		r.fail.Add(1)
	}
}

// ---- DoH ---------------------------------------------------------------

func (r *Resolver) buildClient() {
	r.dohCF = &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        4,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     2 * time.Minute,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return r.dial(ctx, "tcp", "1.1.1.1:443") // always through the tunnel
			},
		},
	}
}

// dohQuery sends one wire-format query as a POST body and parses the A
// answers. Cloudflare's TLS certificate covers 1.1.1.1 itself (IP SAN),
// so the handshake needs no hostname and nothing can be poisoned.
func (r *Resolver) dohQuery(ctx context.Context, url, host string, budget time.Duration) (netip.Addr, uint32, error) {
	qctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	wire, err := buildQuery(host)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	req, err := http.NewRequestWithContext(qctx, http.MethodPost, url, strings.NewReader(string(wire)))
	if err != nil {
		return netip.Addr{}, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.dohCF.Do(req)
	if err != nil {
		return netip.Addr{}, 0, shortErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, 0, fmt.Errorf("http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return netip.Addr{}, 0, shortErr(err)
	}
	return parseA(body)
}

// tcpQuery does classic DNS-over-TCP (2-byte length framing) to 1.1.1.1:53
// through the tunnel.
func (r *Resolver) tcpQuery(ctx context.Context, host string, budget time.Duration) (netip.Addr, uint32, error) {
	tctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	wire, err := buildQuery(host)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	c, err := r.dial(tctx, "tcp", "1.1.1.1:53")
	if err != nil {
		return netip.Addr{}, 0, shortErr(err)
	}
	defer c.Close()
	if deadline, ok := tctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	lenPrefix := make([]byte, 2)
	binary.BigEndian.PutUint16(lenPrefix, uint16(len(wire)))
	if _, err := c.Write(append(lenPrefix, wire...)); err != nil {
		return netip.Addr{}, 0, shortErr(err)
	}
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, lenBuf); err != nil {
		return netip.Addr{}, 0, shortErr(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(lenBuf))
	if _, err := io.ReadFull(c, body); err != nil {
		return netip.Addr{}, 0, shortErr(err)
	}
	return parseA(body)
}

// ---- DNS wire format ---------------------------------------------------

func buildQuery(host string) ([]byte, error) {
	var idbuf [2]byte
	_, _ = rand.Read(idbuf[:])
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, fmt.Errorf("bad name %q: %v", host, err)
	}
	m := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               binary.BigEndian.Uint16(idbuf[:]),
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	return m.Pack()
}

// parseA extracts the first A record (and its TTL) from a DNS response.
func parseA(body []byte) (netip.Addr, uint32, error) {
	var m dnsmessage.Message
	if err := m.Unpack(body); err != nil {
		return netip.Addr{}, 0, fmt.Errorf("bad dns reply: %v", err)
	}
	if !m.Header.Response {
		return netip.Addr{}, 0, errors.New("not a dns response")
	}
	if m.Header.RCode != dnsmessage.RCodeSuccess {
		return netip.Addr{}, 0, fmt.Errorf("rcode %s", m.Header.RCode)
	}
	for _, a := range m.Answers {
		if ar, ok := a.Body.(*dnsmessage.AResource); ok {
			return netip.AddrFrom4(ar.A), a.Header.TTL, nil
		}
	}
	return netip.Addr{}, 0, errors.New("no A record in answer")
}

// ---- small helpers -----------------------------------------------------

// shortErr trims resolver errors to their informative head — the full
// "write udp 172.16.0.2:...: i/o timeout on 1.0.0.1" chains were half the
// log noise in 0.3.0.
func shortErr(err error) error {
	s := err.Error()
	for _, pat := range []string{" context deadline exceeded", " use of closed network connection"} {
		if i := strings.Index(s, pat); i > 0 {
			s = s[:i] + " (timeout)"
			break
		}
	}
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return errors.New(s)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
