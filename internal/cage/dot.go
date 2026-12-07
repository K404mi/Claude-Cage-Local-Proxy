package cage

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	dotDefaultPort = "853"
	dotPoolMaxIdle = 4
	dotPoolIdleTTL = 30 * time.Second
)

type dotIdleConn struct {
	conn     *tls.Conn
	lastUsed time.Time
}

type dotPool struct {
	mu    sync.Mutex
	conns map[string][]dotIdleConn
}

func (p *dotPool) get(endpoint string) *tls.Conn {
	p.mu.Lock()
	list := p.conns[endpoint]
	if len(list) == 0 {
		p.mu.Unlock()
		return nil
	}
	now := time.Now()
	var found *tls.Conn
	var expired []*tls.Conn
	for len(list) > 0 {
		last := list[len(list)-1]
		list = list[:len(list)-1]
		if now.Sub(last.lastUsed) <= dotPoolIdleTTL {
			p.conns[endpoint] = list
			found = last.conn
			break
		}
		expired = append(expired, last.conn)
	}
	if found == nil {
		delete(p.conns, endpoint)
	}
	p.mu.Unlock()
	for _, c := range expired {
		_ = c.Close()
	}
	return found
}

func (p *dotPool) put(endpoint string, conn *tls.Conn) {
	if conn == nil {
		return
	}
	p.mu.Lock()
	if p.conns == nil {
		p.conns = make(map[string][]dotIdleConn)
	}
	list := p.conns[endpoint]
	now := time.Now()
	kept := list[:0]
	var expired []*tls.Conn
	for _, item := range list {
		if now.Sub(item.lastUsed) <= dotPoolIdleTTL {
			kept = append(kept, item)
		} else {
			expired = append(expired, item.conn)
		}
	}
	if len(kept) >= dotPoolMaxIdle {
		expired = append(expired, kept[0].conn)
		kept = append(kept[:0], kept[1:]...)
	}
	p.conns[endpoint] = append(kept, dotIdleConn{conn: conn, lastUsed: now})
	p.mu.Unlock()
	for _, c := range expired {
		_ = c.Close()
	}
}

func (p *dotPool) closeAll() {
	p.mu.Lock()
	all := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, list := range all {
		for _, item := range list {
			_ = item.conn.Close()
		}
	}
}

func isDoTEndpoint(endpoint string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(endpoint)), "tls://")
}

func dotTarget(endpoint string) (addr, serverName string, err error) {
	u, err := validEncryptedDNS(strings.TrimSpace(endpoint))
	if err != nil || u.Scheme != "tls" {
		return "", "", errors.New("invalid DNS-over-TLS endpoint")
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = dotDefaultPort
	}
	return net.JoinHostPort(host, port), host, nil
}

func (e *Egress) dotTLSConfig(serverName string) *tls.Config {
	var cfg *tls.Config
	if e.client != nil {
		if tr, ok := e.client.Transport.(*http.Transport); ok && tr != nil && tr.TLSClientConfig != nil {
			cfg = tr.TLSClientConfig.Clone()
		}
	}
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg.ServerName = serverName
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	return cfg
}

func (e *Egress) dotPoolingDisabled() bool {
	if e.client == nil {
		return false
	}
	tr, ok := e.client.Transport.(*http.Transport)
	return ok && tr != nil && tr.DisableKeepAlives
}

// dialDoT dials a DNS-over-TLS endpoint strictly through e's proxy-only transport.
// When the transport has a custom DialContext (e.g. EgressGate.dialDNS), dialDoT
// uses it so DoT connections inherit gate tracking and revocation.
// handshakeFailed is true when TCP/proxy connect succeeded and the TLS handshake failed.
func (e *Egress) dialDoT(ctx context.Context, addr, serverName string) (*tls.Conn, bool, error) {
	dial := e.DialContext
	if e.client != nil {
		if tr, ok := e.client.Transport.(*http.Transport); ok && tr != nil && tr.DialContext != nil {
			dial = tr.DialContext
		}
	}
	rawConn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, false, err
	}
	tlsConn := tls.Client(rawConn, e.dotTLSConfig(serverName))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, true, err
	}
	return tlsConn, false, nil
}

// exchangeDoTConn performs one RFC 7858 length-prefixed DNS query over conn.
// reusable is true only if the connection completed cleanly and had its deadline cleared.
func exchangeDoTConn(ctx context.Context, conn net.Conn, wire []byte) ([]byte, bool, error) {
	if len(wire) == 0 || len(wire) > 65535 {
		return nil, false, errors.New("invalid DNS wire message length")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, false, err
		}
	} else {
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return nil, false, err
		}
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})

	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := conn.Write(frame); err != nil {
		stop()
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		stop()
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen == 0 {
		stop()
		return nil, false, errors.New("empty DNS-over-TLS response")
	}
	body := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		stop()
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, err
	}
	if !stop() {
		return body, false, nil
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return body, false, nil
	}
	return body, true, nil
}

func (e *Egress) exchangeDoTOnce(ctx context.Context, endpoint string, origID uint16, wire []byte) (*dns.Msg, bool, string, error) {
	addr, serverName, err := dotTarget(endpoint)
	if err != nil {
		return nil, false, "invalid_request", errors.New("invalid DNS request")
	}
	poolKey := addr
	var (
		tlsConn  *tls.Conn
		body     []byte
		reusable bool
	)
	if pooled := e.dot.get(poolKey); pooled != nil {
		var exchangeErr error
		body, reusable, exchangeErr = exchangeDoTConn(ctx, pooled, wire)
		if exchangeErr == nil {
			tlsConn = pooled
		} else {
			_ = pooled.Close()
			if ctx.Err() != nil {
				return nil, true, classifyDNSTransportError(ctx.Err()), errors.New("cage DNS upstream unavailable; check the configured DoT endpoint through the selected proxy")
			}
		}
	}
	if tlsConn == nil {
		var handshakeFailed bool
		var dialErr error
		tlsConn, handshakeFailed, dialErr = e.dialDoT(ctx, addr, serverName)
		if dialErr != nil {
			reason := classifyDNSTransportError(dialErr)
			if handshakeFailed && reason == "eof" {
				reason = "tls_handshake"
			}
			return nil, true, reason, errors.New("cage DNS upstream unavailable; check the configured DoT endpoint through the selected proxy")
		}
		var exchangeErr error
		body, reusable, exchangeErr = exchangeDoTConn(ctx, tlsConn, wire)
		if exchangeErr != nil {
			_ = tlsConn.Close()
			return nil, true, classifyDNSTransportError(exchangeErr), errors.New("cage DNS upstream unavailable; check the configured DoT endpoint through the selected proxy")
		}
	}

	r := new(dns.Msg)
	if err = r.Unpack(body); err != nil {
		_ = tlsConn.Close()
		return nil, false, "invalid_wire", errors.New("invalid DNS upstream response")
	}
	if !r.Response || r.Id != 0 {
		_ = tlsConn.Close()
		return nil, false, "mismatched_reply", errors.New("mismatched DNS upstream response")
	}
	if reusable && !e.dotPoolingDisabled() {
		e.dot.put(poolKey, tlsConn)
	} else {
		_ = tlsConn.Close()
	}
	r.Id = origID
	return r, false, "", nil
}
