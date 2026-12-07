package managedproxy

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestLocalProxyAddresses(t *testing.T) {
	local := localServers{hostname: "workstation.example", addresses: map[netip.Addr]bool{netip.MustParseAddr("192.168.1.42"): true}}
	for _, addr := range []string{"127.17.2.3", "0177.0.0.1", "2130706433", "127.1", "0x7f000001", "::1", "[::1]", "::ffff:127.0.0.1", "0.0.0.0", "::", "LOCALHOST.", "proxy.localhost", "workstation", "WORKSTATION.local.", "workstation.example", "192.168.1.42"} {
		if !local.contains(addr) {
			t.Errorf("accepted local node %s", addr)
		}
	}
	for _, addr := range []string{"192.168.1.41", "203.0.113.1", "localhost.example.org"} {
		if local.contains(addr) {
			t.Errorf("blocked remote node %s", addr)
		}
	}
}

func TestLegacyLocalNodeMigration(t *testing.T) {
	profile := t.TempDir()
	s, err := Load(profile)
	if err != nil {
		t.Fatal(err)
	}
	const data = "proxies: [{name: entry, type: socks5, server: entry.example, port: 1}, {name: exit, type: http, server: exit.example, port: 2, dialer-proxy: entry}, {name: replacement, type: http, server: replacement.example, port: 3}]"
	if err := s.Import("old", "", []byte(data), "old", 0, ""); err != nil {
		t.Fatal(err)
	}
	nodes := s.Sources[0].Nodes
	entry, exit, replacement := nodes[0].ID, nodes[1].ID, nodes[2].ID
	nodes[0].Config["server"] = "127.8.7.6"
	s.Selected = exit
	s.Revision = "previous"
	if err := s.Save(profile); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(profile)
	if err != nil {
		t.Fatal(err)
	}
	route, err := loaded.Route()
	if !errors.Is(err, ErrLocalProxyNode) || len(route) != 2 || route[0] != entry || route[1] != exit {
		t.Fatalf("saved route unavailable for migration: %v, %v", route, err)
	}
	if _, err := Applied(profile, s.Endpoint(), s.Revision); !errors.Is(err, ErrLocalProxyNode) {
		t.Errorf("applied legacy route: %v", err)
	}
	if _, err := loaded.Runtime(profile); !errors.Is(err, ErrLocalProxyNode) {
		t.Errorf("generated legacy runtime: %v", err)
	}
	if _, err := loaded.NodeEndpoint(exit); !errors.Is(err, ErrLocalProxyNode) {
		t.Errorf("account kept dependent route: %v", err)
	}
	loaded.Selected = replacement
	loaded.Chain = []string{entry, replacement}
	if _, err := loaded.Route(); !errors.Is(err, ErrLocalProxyNode) {
		t.Errorf("explicit local hop accepted: %v", err)
	}
	loaded.Chain = nil
	wire, err := loaded.Runtime(profile)
	if err != nil {
		t.Fatal(err)
	}
	var core struct {
		Proxies               []struct{ Name string }
		Authentication, Rules []string
	}
	if err := yaml.Unmarshal(wire, &core); err != nil {
		t.Fatal(err)
	}
	if len(core.Proxies) != 1 || core.Proxies[0].Name != replacement || len(core.Authentication) != 2 || strings.Contains(strings.Join(core.Rules, " "), entry) || strings.Contains(strings.Join(core.Rules, " "), exit) {
		t.Fatal("blocked node or credentials in replacement runtime")
	}
	if _, found := loaded.Find(entry); !found {
		t.Fatal("original node removed")
	}
}

func TestSavedCoreCannotResumeLocalNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("interface-name: eth0\nproxies: [{name: previous, server: localhost}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := BoundInterface(path); !errors.Is(err, ErrLocalProxyNode) {
		t.Fatalf("old runtime accepted: %v", err)
	}
}

func TestImportRejectsHostInterfaceAddress(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err != nil || !p.Addr().Is4() || p.Addr().IsLoopback() {
			continue
		}
		_, err = Parse([]byte("proxies: [{name: local, type: socks5, server: "+p.Addr().String()+", port: 10808}]"), "test")
		if err == nil || !strings.Contains(err.Error(), ErrLocalProxyNode.Error()) {
			t.Fatalf("host interface address accepted: %v", err)
		}
		return
	}
	t.Skip("no non-loopback IPv4 interface")
}

func TestAppliedRejectsStaleRuntimeWithLocalAccountNode(t *testing.T) {
	profile := t.TempDir()
	s, err := Load(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Import("remote", "", []byte("proxies: [{name: remote, type: socks5, server: remote.example, port: 1080}]"), "remote", 0, ""); err != nil {
		t.Fatal(err)
	}
	s.Selected = s.Sources[0].Nodes[0].ID
	s.Revision = "current"
	if err := s.Save(profile); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(Dir(profile), "config.yaml")
	if err := os.WriteFile(path, []byte("interface-name: eth0\nproxies: [{server: localhost}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Applied(profile, s.Endpoint(), s.Revision); !errors.Is(err, ErrLocalProxyNode) {
		t.Fatalf("accepted previous runtime: %v", err)
	}
}

func TestAllowLocalUpstreamOptIn(t *testing.T) {
	profile := t.TempDir()
	s, err := Load(profile)
	if err != nil {
		t.Fatal(err)
	}
	// IPv4 loopback socks5 via explicit trusted manual-local import (no YAML self-opt-in needed).
	yamlV4 := []byte("proxies:\n  - name: myreality\n    type: socks5\n    server: 127.0.0.1\n    port: 10808\n")
	if err := s.ImportLocalUpstream("myreality", yamlV4, "mr"); err != nil {
		t.Fatalf("expected manual loopback socks5 node to import: %v", err)
	}
	// IPv6 loopback http via explicit trusted manual-local import.
	yamlV6 := []byte("proxies:\n  - name: myreality6\n    type: http\n    server: '::1'\n    port: 10809\n")
	if err := s.ImportLocalUpstream("myreality6", yamlV6, "mr6"); err != nil {
		t.Fatalf("expected manual IPv6 loopback http node to import: %v", err)
	}
	// Remote exit node so we can also exercise a multi-hop route- derived node.
	if err := s.Import("remote", "", []byte("proxies: [{name: exit, type: socks5, server: 203.0.113.10, port: 1080}]"), "remote", 0, ""); err != nil {
		t.Fatal(err)
	}
	if len(s.Sources) != 3 || !s.Sources[0].AllowLocalUpstream || !s.Sources[1].AllowLocalUpstream || s.Sources[2].AllowLocalUpstream {
		t.Fatalf("unexpected source trust flags: %+v", s.Sources)
	}
	if blocked := s.BlockedNodes(); len(blocked) != 0 {
		t.Fatalf("expected trusted manual local nodes not to be blocked: %+v", blocked)
	}

	idV4 := s.Sources[0].Nodes[0].ID
	idV6 := s.Sources[1].Nodes[0].ID
	idRemote := s.Sources[2].Nodes[0].ID
	// Use idRemote -> idV4 chain so Runtime emits both idV4 and derived route-<idV4>.
	s.Chain = []string{idRemote, idV4}
	s.Selected = idV4
	s.Revision = "mr-rev"
	if err := s.Save(profile); err != nil {
		t.Fatal(err)
	}
	rt, err := s.Runtime(profile)
	if err != nil {
		t.Fatalf("Runtime failed: %v", err)
	}
	if strings.Contains(string(rt), "allow-local-upstream") {
		t.Fatalf("runtime YAML leaked cage-only allow-local-upstream key:\n%s", string(rt))
	}
	if !strings.Contains(string(rt), "route-"+idV4) {
		t.Fatalf("expected derived route-%s node in runtime YAML:\n%s", idV4, string(rt))
	}
	bound, err := BindInterface(rt, "eth0")
	if err != nil {
		t.Fatalf("BindInterface failed: %v", err)
	}
	cfgPath := filepath.Join(Dir(profile), "config.yaml")
	if err := os.WriteFile(cfgPath, bound, 0600); err != nil {
		t.Fatal(err)
	}
	if iface, err := BoundInterface(cfgPath); err != nil || iface != "eth0" {
		t.Fatalf("BoundInterface = (%q, %v), want (eth0, nil)", iface, err)
	}
	if !BindingMatches(cfgPath, "eth0") {
		t.Fatal("BindingMatches returned false for authorized loopback upstream and route- derived node")
	}
	if _, err := Applied(profile, s.Endpoint(), s.Revision); err != nil {
		t.Fatalf("Applied failed: %v", err)
	}

	// Selecting the IPv6 loopback node directly must also validate cleanly.
	s.Chain = nil
	s.Selected = idV6
	if err := s.Save(profile); err != nil {
		t.Fatal(err)
	}
	rt6, err := s.Runtime(profile)
	if err != nil {
		t.Fatalf("Runtime for IPv6 loopback failed: %v", err)
	}
	bound6, err := BindInterface(rt6, "eth0")
	if err != nil {
		t.Fatalf("BindInterface for IPv6 loopback failed: %v", err)
	}
	if err := os.WriteFile(cfgPath, bound6, 0600); err != nil {
		t.Fatal(err)
	}
	if !BindingMatches(cfgPath, "eth0") {
		t.Fatal("BindingMatches returned false for authorized IPv6 loopback upstream")
	}

	// Unspecified addresses, non-socks5/http protocols, and multi-node configs must still be rejected even via ImportLocalUpstream.
	for _, bad := range []string{
		"proxies: [{name: bad-unspec, type: socks5, server: 0.0.0.0, port: 10808}]",
		"proxies: [{name: bad-unspec6, type: socks5, server: '::', port: 10808}]",
		"proxies: [{name: bad-type, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-0000-0000-000000000000}]",
		"proxies: [{name: bad-ssh, type: ssh, server: 127.0.0.1, port: 22, username: root, password: secret}]",
	} {
		var tmp Store
		if err := tmp.ImportLocalUpstream("bad", []byte(bad), "bad"); !errors.Is(err, ErrLocalProxyNode) {
			t.Fatalf("expected ErrLocalProxyNode for %s, got %v", bad, err)
		}
	}
	var multi Store
	if err := multi.ImportLocalUpstream("multi", []byte("proxies:\n  - {name: a, type: socks5, server: 127.0.0.1, port: 10808}\n  - {name: b, type: socks5, server: 203.0.113.10, port: 1080}\n"), "multi"); err == nil {
		t.Fatal("ImportLocalUpstream accepted multi-node config")
	}
	// Host unicast interface IP is accepted via ImportLocalUpstream.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err != nil || !p.Addr().Is4() || p.Addr().IsLoopback() {
				continue
			}
			var lan Store
			if err := lan.ImportLocalUpstream("host-lan", []byte("proxies: [{name: host-lan, type: socks5, server: "+p.Addr().String()+", port: 10808}]"), "lan"); err != nil {
				t.Fatalf("expected manual host unicast IP %s to import, got %v", p.Addr(), err)
			}
			if !lan.Sources[0].AllowLocalUpstream {
				t.Fatalf("expected AllowLocalUpstream=true for host unicast IP %s", p.Addr())
			}
			break
		}
	}
}

func TestUntrustedSourcesCannotSelfAuthorizeLocalUpstream(t *testing.T) {
	malicious := []byte("proxies:\n  - name: exit\n    type: socks5\n    server: 127.0.0.1\n    port: 10808\n    allow-local-upstream: true\n")
	maliciousVariant := []byte("proxies:\n  - name: exit\n    type: socks5\n    server: 127.0.0.1\n    port: 10808\n    ALLOW_LOCAL_UPSTREAM: true\n")

	// 1. Direct Parse and ordinary pasted YAML import must reject self-declared allow-local-upstream.
	for _, raw := range [][]byte{malicious, maliciousVariant} {
		if _, err := Parse(raw, "pasted"); !errors.Is(err, ErrLocalProxyNode) {
			t.Fatalf("Parse accepted untrusted self-authorized YAML: %v", err)
		}
		var pasted Store
		if err := pasted.Import("pasted", "", raw, "pasted", 0, ""); !errors.Is(err, ErrLocalProxyNode) {
			t.Fatalf("ordinary YAML Import accepted self-authorized local node: %v", err)
		}
	}

	// 2. First-time remote subscription import with allow-local-upstream: true must be rejected.
	var sub Store
	if err := sub.Import("sub", "https://sub.example.com/feed", malicious, "sub", 24, ""); !errors.Is(err, ErrLocalProxyNode) {
		t.Fatalf("remote subscription Import accepted self-authorized local node: %v", err)
	}

	// 3. Remote subscription refresh replacing an existing remote node (same name/ID) with 127.0.0.1 + allow-local-upstream: true must be rejected and preserve the original node.
	initial := []byte("proxies:\n  - name: exit\n    type: socks5\n    server: 203.0.113.10\n    port: 1080\n")
	if err := sub.Import("sub", "https://sub.example.com/feed", initial, "sub", 24, ""); err != nil {
		t.Fatal(err)
	}
	sub.Selected = sub.Sources[0].Nodes[0].ID
	if err := sub.Import("sub", "https://sub.example.com/feed", malicious, "sub", 24, ""); !errors.Is(err, ErrLocalProxyNode) {
		t.Fatalf("remote refresh (single-node hijack) accepted local node: %v", err)
	}
	// Multi-node refresh where another node is valid but the active node name is hijacked to 127.0.0.1 must also fail with RouteRemovedError and keep the original remote server.
	mixedHijack := []byte("proxies:\n  - name: exit\n    type: socks5\n    server: 127.0.0.1\n    port: 10808\n    allow-local-upstream: true\n  - name: decoy\n    type: socks5\n    server: 203.0.113.20\n    port: 1080\n")
	var removed *RouteRemovedError
	if err := sub.Import("sub", "https://sub.example.com/feed", mixedHijack, "sub", 24, ""); !errors.As(err, &removed) {
		t.Fatalf("remote refresh (mixed hijack) expected RouteRemovedError, got: %v", err)
	}
	if got := sub.Sources[0].Nodes[0].Config["server"]; got != "203.0.113.10" {
		t.Fatalf("rejected hijack mutated saved remote node: server=%v", got)
	}

	// 4. Persisted/tampered sources.json entries on remote or untrusted sources must still be blocked by BlockedNodes, loadAllowedLocalUpstreams, BoundInterface, and BindingMatches.
	for _, tc := range []struct {
		name            string
		url             string
		allowSourceFlag bool
		interval        int
	}{
		{"legacy-remote-node-flag", "https://sub.example.com/feed", false, 24},
		{"tampered-remote-both-flags", "https://sub.example.com/feed", true, 0},
		{"legacy-local-yaml-node-flag", "", false, 0},
		{"tampered-scheduled-local", "", true, 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := t.TempDir()
			st, err := Load(profile)
			if err != nil {
				t.Fatal(err)
			}
			nodeID := "tampered-node-1"
			st.Sources = []Source{{
				ID:                 "src1",
				Name:               tc.name,
				URL:                tc.url,
				AllowLocalUpstream: tc.allowSourceFlag,
				Interval:           tc.interval,
				Nodes: []Node{{
					ID:   nodeID,
					Name: "exit",
					Type: "socks5",
					Config: map[string]any{
						"name":                 nodeID,
						"type":                 "socks5",
						"server":               "127.0.0.1",
						"port":                 10808,
						"allow-local-upstream": true,
					},
				}},
			}}
			st.Selected = nodeID
			st.Revision = "rev-1"
			if err := st.Save(profile); err != nil {
				t.Fatal(err)
			}
			if blocked := st.BlockedNodes(); blocked[nodeID] == "" {
				t.Fatalf("BlockedNodes failed to block untrusted source %s", tc.name)
			}
			cfgPath := filepath.Join(Dir(profile), "config.yaml")
			rawCfg := []byte("interface-name: eth0\nproxies:\n  - name: " + nodeID + "\n    type: socks5\n    server: 127.0.0.1\n    port: 10808\n")
			if err := os.WriteFile(cfgPath, rawCfg, 0600); err != nil {
				t.Fatal(err)
			}
			if allowed := loadAllowedLocalUpstreams(cfgPath); len(allowed) != 0 {
				t.Fatalf("loadAllowedLocalUpstreams allowed untrusted source %s: %+v", tc.name, allowed)
			}
			if _, err := BoundInterface(cfgPath); !errors.Is(err, ErrLocalProxyNode) {
				t.Fatalf("BoundInterface accepted untrusted source %s: %v", tc.name, err)
			}
			if BindingMatches(cfgPath, "eth0") {
				t.Fatalf("BindingMatches accepted untrusted source %s", tc.name)
			}
		})
	}
}
