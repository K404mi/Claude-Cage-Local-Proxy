package cage

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type testDoTServer struct {
	addr     string
	cert     *x509.Certificate
	listener net.Listener
	conns    atomic.Int32
	queries  atomic.Int32
	mu       sync.Mutex
	active   map[net.Conn]struct{}
}

func newTestDoTServer(t *testing.T, handler func(q *dns.Msg) *dns.Msg) *testDoTServer {
	t.Helper()
	// Borrow httptest's generated localhost/127.0.0.1 TLS certificate.
	certSrc := httptest.NewTLSServer(http.NotFoundHandler())
	tlsCert := certSrc.TLS.Certificates[0]
	x509Cert := certSrc.Certificate()
	certSrc.Close()

	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &testDoTServer{
		addr:     ln.Addr().String(),
		cert:     x509Cert,
		listener: ln,
		active:   make(map[net.Conn]struct{}),
	}
	t.Cleanup(func() {
		_ = ln.Close()
		s.closeActive()
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			s.mu.Lock()
			s.active[conn] = struct{}{}
			s.mu.Unlock()
			go func(c net.Conn) {
				defer func() {
					s.mu.Lock()
					delete(s.active, c)
					s.mu.Unlock()
					_ = c.Close()
				}()
				for {
					var lenBuf [2]byte
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(lenBuf[:]))
					buf := make([]byte, n)
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					q := new(dns.Msg)
					if err := q.Unpack(buf); err != nil {
						return
					}
					s.queries.Add(1)
					reply := handler(q)
					if reply == nil {
						return
					}
					wire, err := reply.Pack()
					if err != nil {
						return
					}
					frame := make([]byte, 2+len(wire))
					binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
					copy(frame[2:], wire)
					if _, err := c.Write(frame); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return s
}

func (s *testDoTServer) url() string { return "tls://" + s.addr }

func (s *testDoTServer) activeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.active)
}

func (s *testDoTServer) closeActive() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.active))
	for c := range s.active {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestValidEncryptedDNSAndDoT(t *testing.T) {
	for _, good := range []string{
		"https://1.1.1.1/dns-query",
		"tls://dns.quad9.net",
		"TLS://dns.quad9.net",
		"Tls://9.9.9.9:853",
		"tls://9.9.9.9:853",
		"tls://149.112.112.112:853",
		"tls://[2620:fe::fe]",
		"tls://[2620:fe::fe]:853",
		"TLS://[2620:fe::fe]:853",
	} {
		cfg := DefaultConfig()
		cfg.DNSURL = good
		if err := cfg.Validate(); err != nil {
			t.Errorf("expected valid DNS URL %q, got error: %v", good, err)
		}
		cfg = DefaultConfig()
		cfg.DNS = NewDNSOptions([]string{good}, nil, false)
		if err := cfg.Validate(); err != nil {
			t.Errorf("expected valid fallback DNS URL %q, got error: %v", good, err)
		}
	}

	for _, ep := range []string{"tls://dns.quad9.net", "TLS://dns.quad9.net", "  TLS://9.9.9.9:853  ", "Tls://[2620:fe::fe]"} {
		if !isDoTEndpoint(ep) {
			t.Errorf("isDoTEndpoint(%q) = false, want true", ep)
		}
	}
	for _, ep := range []string{"https://1.1.1.1/dns-query", "HTTPS://1.1.1.1/dns-query", ""} {
		if isDoTEndpoint(ep) {
			t.Errorf("isDoTEndpoint(%q) = true, want false", ep)
		}
	}
	if addr, sni, err := dotTarget("TLS://dns.quad9.net"); err != nil || addr != "dns.quad9.net:853" || sni != "dns.quad9.net" {
		t.Errorf("dotTarget(TLS://dns.quad9.net) = (%q, %q, %v)", addr, sni, err)
	}
	if addr, sni, err := dotTarget("  TLS://9.9.9.9:853  "); err != nil || addr != "9.9.9.9:853" || sni != "9.9.9.9" {
		t.Errorf("dotTarget(padded TLS://9.9.9.9:853) = (%q, %q, %v)", addr, sni, err)
	}

	if got := DNSHost("tls://dns.quad9.net"); got != "dns.quad9.net" {
		t.Errorf("DNSHost(tls://dns.quad9.net) = %q", got)
	}
	if got := DNSHost("TLS://dns.quad9.net"); got != "dns.quad9.net" {
		t.Errorf("DNSHost(TLS://dns.quad9.net) = %q", got)
	}
	if got := DNSHost("tls://9.9.9.9:853"); got != "9.9.9.9" {
		t.Errorf("DNSHost(tls://9.9.9.9:853) = %q", got)
	}

	for _, bad := range []string{
		"http://1.1.1.1/dns-query",
		"tls://",
		"tls://9.9.9.9/dns-query",
		"tls://9.9.9.9/",
		"tls://9.9.9.9?a=1",
		"tls://user@9.9.9.9",
		"tls://9.9.9.9#frag",
		"tls://9.9.9.9:0",
		"tls://9.9.9.9:70000",
	} {
		cfg := DefaultConfig()
		cfg.DNSURL = bad
		if err := cfg.Validate(); err == nil {
			t.Errorf("expected invalid DNS URL %q to be rejected", bad)
		}
	}

	// Host bootstrap DNS must stay numeric IP HTTPS DoH only.
	cfg := DefaultConfig()
	cfg.DNS = NewDNSOptions(nil, []string{"tls://9.9.9.9:853"}, false)
	if err := cfg.Validate(); err == nil {
		t.Fatal("bootstrap DNS must reject tls:// endpoints")
	}
}

func TestExchangeDNSOverDoTAndConnectionReuse(t *testing.T) {
	var sawWireIDZero atomic.Bool
	srv := newTestDoTServer(t, func(q *dns.Msg) *dns.Msg {
		if q.Id == 0 {
			sawWireIDZero.Store(true)
		}
		reply := new(dns.Msg)
		reply.SetReply(q)
		reply.RecursionAvailable = true
		reply.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("151.101.2.132").To4(),
			},
		}
		return reply
	})

	p, connects := testProxy(t)
	defer p.Close()

	cfg := DefaultConfig()
	cfg.ProxyURL = p.URL
	cfg.DNSURL = srv.url()

	e, err := NewEgress(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.CloseIdleConnections()

	pool := x509.NewCertPool()
	pool.AddCert(srv.cert)
	e.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}

	q := new(dns.Msg).SetQuestion("deb.debian.org.", dns.TypeA)
	q.Id = 0x1234

	reply, err := e.ExchangeDNS(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Id != 0x1234 || !sawWireIDZero.Load() {
		t.Fatalf("wire ID handling wrong: reply.Id=%#x sawZero=%v", reply.Id, sawWireIDZero.Load())
	}
	if connects.Load() != 1 || srv.conns.Load() != 1 || srv.queries.Load() != 1 {
		t.Fatalf("first query counts wrong: proxy=%d conns=%d queries=%d", connects.Load(), srv.conns.Load(), srv.queries.Load())
	}

	// Second query must reuse the pooled TLS connection.
	q2 := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	q2.Id = 0x5678
	reply2, err := e.ExchangeDNS(t.Context(), q2)
	if err != nil {
		t.Fatal(err)
	}
	if reply2.Id != 0x5678 {
		t.Fatalf("second query ID mismatch: got %#x", reply2.Id)
	}
	if connects.Load() != 1 || srv.conns.Load() != 1 || srv.queries.Load() != 2 {
		t.Fatalf("expected pooled DoT reuse: proxy=%d conns=%d queries=%d", connects.Load(), srv.conns.Load(), srv.queries.Load())
	}

	// Server closing the idle socket must trigger transparent redial on next query.
	srv.closeActive()
	if _, err := e.ExchangeDNS(t.Context(), q2); err != nil {
		t.Fatalf("redial after idle close failed: %v", err)
	}
	if connects.Load() != 2 || srv.conns.Load() != 2 || srv.queries.Load() != 3 {
		t.Fatalf("expected redial counts: proxy=%d conns=%d queries=%d", connects.Load(), srv.conns.Load(), srv.queries.Load())
	}

	// When proxy goes down and idle conns are closed, ExchangeDNS must fail closed.
	e.CloseIdleConnections()
	p.Close()
	if _, err := e.ExchangeDNS(t.Context(), q2); err == nil {
		t.Fatal("DoT query succeeded after proxy shutdown")
	}
}

func TestExchangeDNSOverUppercaseDoTScheme(t *testing.T) {
	srv := newTestDoTServer(t, func(q *dns.Msg) *dns.Msg {
		reply := new(dns.Msg)
		reply.SetReply(q)
		reply.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("151.101.2.132").To4(),
			},
		}
		return reply
	})

	p, connects := testProxy(t)
	defer p.Close()

	cfg := DefaultConfig()
	cfg.ProxyURL = p.URL
	cfg.DNSURL = "TLS://" + srv.addr

	e, err := NewEgress(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.CloseIdleConnections()

	pool := x509.NewCertPool()
	pool.AddCert(srv.cert)
	e.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}

	q := new(dns.Msg).SetQuestion("deb.debian.org.", dns.TypeA)
	if _, err := e.ExchangeDNS(t.Context(), q); err != nil {
		t.Fatalf("ExchangeDNS with uppercase TLS:// failed: %v", err)
	}
	res, err := e.CheckDNSEndpoints(t.Context(), cfg, DefaultDNSCheckTarget)
	if err != nil {
		t.Fatalf("CheckDNSEndpoints with uppercase TLS:// failed: %v", err)
	}
	if !res.OK || len(res.Endpoints) != 1 || res.Endpoints[0].Status != DNSCheckOK {
		t.Fatalf("unexpected uppercase TLS:// check result: %+v", res)
	}
	if srv.queries.Load() != 2 || connects.Load() < 2 {
		t.Fatalf("unexpected uppercase TLS:// counts: queries=%d proxy=%d", srv.queries.Load(), connects.Load())
	}
}

func TestEgressGateTracksAndRevokesDoTConnections(t *testing.T) {
	srv := newTestDoTServer(t, func(q *dns.Msg) *dns.Msg {
		reply := new(dns.Msg)
		reply.SetReply(q)
		reply.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("151.101.2.132").To4(),
			},
		}
		return reply
	})

	p, connects := testProxy(t)
	defer p.Close()

	cfg := DefaultConfig()
	cfg.ProxyURL = p.URL
	cfg.ProxyRevision = "rev-1"
	cfg.DNSURL = srv.url()

	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close("test complete")

	pool := x509.NewCertPool()
	pool.AddCert(srv.cert)
	g.raw.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}

	q := new(dns.Msg).SetQuestion("deb.debian.org.", dns.TypeA)
	if _, err := g.ExchangeDNS(t.Context(), q); !errors.Is(err, ErrGateClosed) {
		t.Fatalf("closed gate accepted DoT query: %v", err)
	}
	if srv.conns.Load() != 0 {
		t.Fatalf("closed gate dialed DoT server: conns=%d", srv.conns.Load())
	}

	waitServerActiveZero := func(phase string) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for srv.activeCount() != 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := srv.activeCount(); got != 0 {
			t.Fatalf("%s: DoT server still has %d active connection(s)", phase, got)
		}
	}

	dotPoolEmpty := func() bool {
		g.raw.dot.mu.Lock()
		defer g.raw.dot.mu.Unlock()
		return len(g.raw.dot.conns) == 0
	}

	// Open gate: two queries should share one tracked, pooled DoT connection.
	fixtureGrant(t, g)
	if _, err := g.ExchangeDNS(t.Context(), q); err != nil {
		t.Fatalf("first gated DoT query failed: %v", err)
	}
	if _, err := g.ExchangeDNS(t.Context(), q); err != nil {
		t.Fatalf("second gated DoT query failed: %v", err)
	}
	if got := g.Status().Connections; got != 1 {
		t.Fatalf("expected 1 tracked DoT connection in gate, got %d", got)
	}
	if srv.conns.Load() != 1 || connects.Load() != 1 || srv.queries.Load() != 2 {
		t.Fatalf("unexpected gated DoT counts: conns=%d proxy=%d queries=%d", srv.conns.Load(), connects.Load(), srv.queries.Load())
	}

	// Closing the gate must revoke and close the pooled DoT connection.
	g.Close("revoke dot")
	if got := g.Status().Connections; got != 0 {
		t.Fatalf("gate still tracks %d connection(s) after Close", got)
	}
	if !dotPoolEmpty() {
		t.Fatal("DoT pool not cleared after gate Close")
	}
	waitServerActiveZero("after gate Close")
	if _, err := g.ExchangeDNS(t.Context(), q); !errors.Is(err, ErrGateClosed) {
		t.Fatalf("DoT query succeeded after gate Close: %v", err)
	}

	// Re-opening must dial a fresh DoT connection.
	fixtureGrant(t, g)
	if _, err := g.ExchangeDNS(t.Context(), q); err != nil {
		t.Fatalf("DoT query after re-grant failed: %v", err)
	}
	if srv.conns.Load() != 2 || connects.Load() != 2 || g.Status().Connections != 1 {
		t.Fatalf("expected fresh DoT dial after Close: conns=%d proxy=%d tracked=%d", srv.conns.Load(), connects.Load(), g.Status().Connections)
	}

	// Changing proxy revision must also revoke and close the pooled DoT connection.
	nextCfg := cfg
	nextCfg.ProxyRevision = "rev-2"
	if err := g.SyncProxyRevision(nextCfg); err != nil {
		t.Fatalf("SyncProxyRevision failed: %v", err)
	}
	if got := g.Status().Connections; got != 0 {
		t.Fatalf("gate still tracks %d connection(s) after SyncProxyRevision", got)
	}
	if !dotPoolEmpty() {
		t.Fatal("DoT pool not cleared after SyncProxyRevision")
	}
	waitServerActiveZero("after SyncProxyRevision")
	if _, err := g.ExchangeDNS(t.Context(), q); !errors.Is(err, ErrGateClosed) {
		t.Fatalf("DoT query succeeded after SyncProxyRevision: %v", err)
	}

	fixtureGrant(t, g)
	if _, err := g.ExchangeDNS(t.Context(), q); err != nil {
		t.Fatalf("DoT query after SyncProxyRevision re-grant failed: %v", err)
	}
	if srv.conns.Load() != 3 || connects.Load() != 3 {
		t.Fatalf("expected fresh DoT dial after SyncProxyRevision: conns=%d proxy=%d", srv.conns.Load(), connects.Load())
	}
}

func TestExchangeDNSFailoverFromDoHToDoT(t *testing.T) {
	var dohDown atomic.Bool
	var dohHits atomic.Int32
	dohDown.Store(true)
	primary := dohServer(t, &dohDown, &dohHits)
	backup := newTestDoTServer(t, func(q *dns.Msg) *dns.Msg {
		reply := new(dns.Msg)
		reply.SetReply(q)
		return reply
	})

	p, connects := testProxy(t)
	defer p.Close()

	cfg := DefaultConfig()
	cfg.ProxyURL = p.URL
	cfg.DNSURL = primary.URL
	cfg.DNS = NewDNSOptions([]string{backup.url()}, nil, false)

	e, err := NewEgress(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.CloseIdleConnections()

	pool := x509.NewCertPool()
	pool.AddCert(primary.Certificate())
	pool.AddCert(backup.cert)
	e.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}

	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	if _, err := e.ExchangeDNS(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	if dohHits.Load() != 1 || backup.queries.Load() != 1 || connects.Load() < 2 {
		t.Fatalf("failover counts wrong: doh=%d dot=%d proxy=%d", dohHits.Load(), backup.queries.Load(), connects.Load())
	}
}

func TestCheckDNSEndpointsSupportsDoT(t *testing.T) {
	// 1. TLS failure (accepts TCP and immediately closes).
	tlsFailListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tlsFailListener.Close() })
	go func() {
		for {
			conn, err := tlsFailListener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	// 2. Working DoT returning Fake-IP + public IPv4.
	okServer := newTestDoTServer(t, func(q *dns.Msg) *dns.Msg {
		reply := new(dns.Msg)
		reply.SetReply(q)
		reply.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("198.18.0.1").To4(),
			},
			&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("151.101.2.132").To4(),
			},
		}
		return reply
	})

	// 3. DoT REFUSED.
	refusedServer := newTestDoTServer(t, func(q *dns.Msg) *dns.Msg {
		reply := new(dns.Msg)
		reply.SetRcode(q, dns.RcodeRefused)
		return reply
	})

	// 4. DoT empty answer.
	emptyServer := newTestDoTServer(t, func(q *dns.Msg) *dns.Msg {
		reply := new(dns.Msg)
		reply.SetReply(q)
		return reply
	})

	p, connects := testProxy(t)
	cfg := DefaultConfig()
	cfg.ProxyURL = p.URL
	cfg.DNSURL = "tls://" + tlsFailListener.Addr().String()
	cfg.DNS = NewDNSOptions([]string{
		okServer.url(),
		refusedServer.url(),
		emptyServer.url(),
	}, nil, false)

	e, err := NewEgress(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.CloseIdleConnections()

	pool := x509.NewCertPool()
	pool.AddCert(okServer.cert)
	pool.AddCert(refusedServer.cert)
	pool.AddCert(emptyServer.cert)
	e.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}

	res, err := e.CheckDNSEndpoints(t.Context(), cfg, DefaultDNSCheckTarget)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || len(res.Endpoints) != 4 || connects.Load() < 4 {
		t.Fatalf("unexpected DoT check result: %+v connects=%d", res, connects.Load())
	}
	want := []struct {
		role, status, detail, addr string
	}{
		{"primary", DNSCheckConnection, "tls", ""},
		{"fallback", DNSCheckOK, "", "151.101.2.132"},
		{"fallback", DNSCheckResponse, "REFUSED", ""},
		{"fallback", DNSCheckNoAddress, "", ""},
	}
	for i, w := range want {
		got := res.Endpoints[i]
		if got.Role != w.role || got.Status != w.status || got.Detail != w.detail {
			t.Errorf("endpoint[%d]: got role=%q status=%q detail=%q; want %+v", i, got.Role, got.Status, got.Detail, w)
		}
		if w.addr != "" && (len(got.Addresses) != 1 || got.Addresses[0] != w.addr) {
			t.Errorf("endpoint[%d]: addresses=%v want=[%s]", i, got.Addresses, w.addr)
		}
	}

	p.Close()
	downRes, err := e.CheckDNSEndpoints(t.Context(), cfg, DefaultDNSCheckTarget)
	if err != nil {
		t.Fatal(err)
	}
	if downRes.OK {
		t.Fatalf("expected OK=false during proxy outage, got %+v", downRes)
	}
	for i, ep := range downRes.Endpoints {
		if ep.Status != DNSCheckConnection || ep.Detail != "connection" {
			t.Errorf("outage endpoint[%d]: status=%q detail=%q want=connection/connection", i, ep.Status, ep.Detail)
		}
	}
}

func TestDoTRejectsInvalidFramesAndUntrustedCert(t *testing.T) {
	q := new(dns.Msg).SetQuestion("deb.debian.org.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Zero-length and truncated RFC 7858 frames must fail without marking the conn reusable.
	for _, tc := range []struct {
		name  string
		reply []byte
	}{
		{"zero-length", []byte{0x00, 0x00}},
		{"truncated-body", []byte{0x00, 0x20, 0x01, 0x02, 0x03}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			go func() {
				defer serverConn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(serverConn, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				_, _ = io.CopyN(io.Discard, serverConn, int64(n))
				_, _ = serverConn.Write(tc.reply)
			}()
			_, reusable, err := exchangeDoTConn(t.Context(), clientConn, wire)
			if err == nil || reusable {
				t.Fatalf("%s: expected error and reusable=false, got err=%v reusable=%v", tc.name, err, reusable)
			}
		})
	}

	// 2. Untrusted TLS certificate must fail with tls detail.
	srv := newTestDoTServer(t, func(q *dns.Msg) *dns.Msg {
		reply := new(dns.Msg)
		reply.SetReply(q)
		return reply
	})
	p, _ := testProxy(t)
	defer p.Close()

	cfg := DefaultConfig()
	cfg.ProxyURL = p.URL
	cfg.DNSURL = srv.url()
	e, err := NewEgress(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.CloseIdleConnections()

	// Intentionally leave default system roots (untrusted self-signed cert) -> TLS verification must fail.
	if _, err := e.ExchangeDNS(t.Context(), q); err == nil {
		t.Fatal("DoT query succeeded against untrusted certificate")
	}
	res, err := e.CheckDNSEndpoints(t.Context(), cfg, DefaultDNSCheckTarget)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || len(res.Endpoints) != 1 || res.Endpoints[0].Status != DNSCheckConnection || res.Endpoints[0].Detail != "tls" {
		t.Fatalf("expected TLS verification failure detail=tls, got %+v", res)
	}
}
