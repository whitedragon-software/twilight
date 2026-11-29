package resolver

import (
        "context"
        "encoding/binary"
        "errors"
        "io"
        "net"
        "testing"
        "time"

        "golang.org/x/net/dns/dnsmessage"
)

// mustAResponse packs a DNS reply carrying one A record.
func mustAResponse(t *testing.T, id uint16, host string, ip [4]byte, ttl uint32) []byte {
        t.Helper()
        name, err := dnsmessage.NewName(host + ".")
        if err != nil {
                t.Fatal(err)
        }
        m := dnsmessage.Message{
                Header: dnsmessage.Header{
                        ID:       id,
                        Response: true,
                        RCode:    dnsmessage.RCodeSuccess,
                },
                Questions: []dnsmessage.Question{{
                        Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
                }},
                Answers: []dnsmessage.Resource{{
                        Header: dnsmessage.ResourceHeader{
                                Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl,
                        },
                        Body: &dnsmessage.AResource{A: ip},
                }},
        }
        buf, err := m.Pack()
        if err != nil {
                t.Fatal(err)
        }
        return buf
}

func TestBuildQueryAndParseA(t *testing.T) {
        wire, err := buildQuery("example.com")
        if err != nil {
                t.Fatalf("buildQuery: %v", err)
        }
        // Reconstruct the ID so we can craft a matching response.
        id := binary.BigEndian.Uint16(wire[:2])
        body := mustAResponse(t, id, "example.com", [4]byte{93, 184, 216, 34}, 1800)
        ip, ttl, err := parseA(body)
        if err != nil {
                t.Fatalf("parseA: %v", err)
        }
        if ip.String() != "93.184.216.34" {
                t.Fatalf("got ip %s", ip)
        }
        if ttl != 1800 {
                t.Fatalf("got ttl %d", ttl)
        }
}

func TestParseARejectsNXDomain(t *testing.T) {
        name, _ := dnsmessage.NewName("nope.example.")
        m := dnsmessage.Message{
                Header: dnsmessage.Header{ID: 1, Response: true, RCode: dnsmessage.RCodeNameError},
                Questions: []dnsmessage.Question{{
                        Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
                }},
        }
        buf, _ := m.Pack()
        if _, _, err := parseA(buf); err == nil {
                t.Fatal("expected error for NXDOMAIN")
        }
}

// fakeDNSServer serves DNS-over-TCP with a canned A answer on a loopback
// listener — the offline stand-in for 1.1.1.1:53 through the tunnel.
func fakeDNSServer(t *testing.T, answerHost string, ip [4]byte) net.Listener {
        t.Helper()
        ln, err := net.Listen("tcp", "127.0.0.1:0")
        if err != nil {
                t.Fatal(err)
        }
        go func() {
                for {
                        c, err := ln.Accept()
                        if err != nil {
                                return
                        }
                        go func(c net.Conn) {
                                defer c.Close()
                                lenBuf := make([]byte, 2)
                                if _, err := io.ReadFull(c, lenBuf); err != nil {
                                        return
                                }
                                q := make([]byte, binary.BigEndian.Uint16(lenBuf))
                                if _, err := io.ReadFull(c, q); err != nil {
                                        return
                                }
                                id := binary.BigEndian.Uint16(q[:2])
                                var m dnsmessage.Message
                                if m.Unpack(q) != nil {
                                        return
                                }
                                name := m.Questions[0].Name
                                resp := dnsmessage.Message{
                                        Header:    dnsmessage.Header{ID: id, Response: true, RCode: dnsmessage.RCodeSuccess},
                                        Questions: m.Questions,
                                        Answers: []dnsmessage.Resource{{
                                                Header: dnsmessage.ResourceHeader{
                                                        Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 120,
                                                },
                                                Body: &dnsmessage.AResource{A: ip},
                                        }},
                                }
                                buf, err := resp.Pack()
                                if err != nil {
                                        return
                                }
                                out := make([]byte, 2)
                                binary.BigEndian.PutUint16(out, uint16(len(buf)))
                                c.Write(append(out, buf...))
                        }(c)
                }
        }()
        return ln
}

// TestLookupFallsBackToTCP walks the whole chain: UDP arm fails, DoH arm
// fails (dial refused), TCP fallback must carry the lookup.
func TestLookupFallsBackToTCP(t *testing.T) {
        ln := fakeDNSServer(t, "target.test", [4]byte{10, 1, 2, 3})
        defer ln.Close()

        r := New(func(ctx context.Context, network, addr string) (net.Conn, error) {
                if addr == "1.1.1.1:53" {
                        return net.Dial(network, ln.Addr().String())
                }
                return nil, errors.New("connection refused (fake)") // 1.1.1.1:443 DoH
        })

        udp := func(ctx context.Context, host string) ([]string, error) {
                return nil, errors.New("write udp 172.16.0.2:1: i/o timeout")
        }

        ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
        defer cancel()
        ip, err := r.Lookup(ctx, "target.test", udp)
        if err != nil {
                t.Fatalf("Lookup: %v", err)
        }
        if ip.String() != "10.1.2.3" {
                t.Fatalf("got %s", ip)
        }
        st := r.Stats()
        if st.TCP != 1 || st.OK != 1 {
                t.Fatalf("unexpected stats %+v", st)
        }

        // Second lookup must come from the cache.
        ip2, err := r.Lookup(ctx, "target.test", udp)
        if err != nil || ip2 != ip {
                t.Fatalf("cache lookup: %s, %v", ip2, err)
        }
        if st := r.Stats(); st.Cache != 1 {
                t.Fatalf("expected cache hit, stats %+v", st)
        }
}

func TestShortErrTrimsTimeoutNoise(t *testing.T) {
        e := errors.New("Post \"https://1.1.1.1/dns-query\": context deadline exceeded")
        got := shortErr(e).Error()
        if len(got) >= len(e.Error()) {
                t.Fatalf("expected trimmed error, got %q", got)
        }
}
