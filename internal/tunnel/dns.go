// DNS bridging: the tunnel hands the resolver a fresh netstack-UDP lookup
// on every call (the netstack instance changes on reconnect) and the
// resolver does the rest — see internal/resolver for the DoH-over-TCP +
// UDP race, single-flight cache and statistics that replaced the old
// UDP-only path (the "write udp ... i/o timeout" failure in 0.3.0).
package tunnel

import (
	"context"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// resolveHost returns the address to dial for host. Delegates to the
// session resolver; the caller's ctx bounds the whole lookup (the proxy
// hands in its dial budget).
func (m *Manager) resolveHost(ctx context.Context, host string) (netip.Addr, error) {
	m.mu.Lock()
	tnet := m.tnet
	m.mu.Unlock()
	return m.res.Lookup(ctx, host, m.netstackLookup(tnet))
}

// netstackLookup wraps the netstack's hostname lookup (UDP DNS inside the
// tunnel) as a resolver race arm. nil when no session is live — the
// resolver then relies on DoH/TCP and fails fast with a clear error.
func (m *Manager) netstackLookup(tnet *netstack.Net) func(ctx context.Context, host string) ([]string, error) {
	if tnet == nil {
		return nil
	}
	return func(ctx context.Context, host string) ([]string, error) {
		return tnet.LookupContextHost(ctx, host)
	}
}

// addrHostPort parses "host:port" into a netip.AddrPort for dialAddr.
// Literal IPs parse directly; hostnames are NOT resolved here (the DoH
// dialer only ever passes literals like 1.1.1.1:443).
func addrHostPort(addr string) netip.AddrPort {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.AddrPort{}
	}
	port, err := parsePort(portStr)
	if err != nil {
		return netip.AddrPort{}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), port)
}
