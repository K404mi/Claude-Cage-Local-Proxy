package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
)

func localUpdateServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := testServer(t)
	if !strings.HasPrefix(s.profile, os.TempDir()) {
		t.Fatalf("profile %q is outside the test temp dir", s.profile)
	}
	p, _ := managedproxy.Load(s.profile)
	if err := p.Import("本地", "", []byte(`proxies:
  - {name: A, type: socks5, server: 203.0.113.10, port: 1081, username: u, password: keep-secret}
  - {name: B, type: socks5, server: 203.0.113.10, port: 1082}
`), "local", 0, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.Import("订阅", "https://sub.example.com/x", []byte(`proxies: [{name: R, type: socks5, server: 203.0.113.10, port: 1090}]`), "remote", 0, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.Save(s.profile); err != nil {
		t.Fatal(err)
	}
	validate, start := validateProxyCore, startProxyCore
	t.Cleanup(func() { validateProxyCore, startProxyCore = validate, start })
	validateProxyCore = func(_ context.Context, profile string, p managedproxy.Store) error {
		_, err := p.Runtime(profile)
		return err
	}
	startProxyCore = func(context.Context, string, managedproxy.Store) error { return nil }
	a := p.Sources[1].Nodes[0].ID
	if err := s.changeProxy("select", proxyInput{NodeID: a}, nil); err != nil {
		t.Fatal(err)
	}
	c, _ := loadConfig(s.configPath)
	c.ExitPolicy.Mode = "static"
	c.ExitPolicy = c.ExitPolicy.BindMissing(cage.ExitLocation{IP: "1.1.1.1", CountryCode: "US"})
	if err := s.saveExitPolicyConfig(c); err != nil {
		t.Fatal(err)
	}
	return s, a
}

func nodeConfig(t *testing.T, s *Server, source, name string) map[string]any {
	t.Helper()
	p, _ := managedproxy.Load(s.profile)
	for _, src := range p.Sources {
		if src.ID != source {
			continue
		}
		for _, n := range src.Nodes {
			if n.Name == name {
				return n.Config
			}
		}
	}
	return nil
}

func refreshProxyJob(t *testing.T, s *Server, in proxyInput) Job {
	t.Helper()
	body, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	w := request(s, "POST", "/api/proxy/refresh", s.origin, string(body), true)
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	return awaitJobIdle(t, &s.jobs)
}

func TestLocalSourceRefreshFromNewYAMLKeepsSelectionAndBinding(t *testing.T) {
	s, a := localUpdateServer(t)
	err := s.changeProxy("refresh", proxyInput{ID: "local", Content: `proxies:
  - {name: A, type: socks5, server: 203.0.113.20, port: 2081, username: u, password: new-secret}
  - {name: C, type: http, server: 203.0.113.30, port: 3128}
`}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := managedproxy.Load(s.profile)
	cfg, _ := loadConfig(s.configPath)
	if p.Selected != a || cfg.ExitPolicy.IP != "1.1.1.1" {
		t.Fatalf("update lost the selection or exit binding: selected=%s policy=%+v", p.Selected, cfg.ExitPolicy)
	}
	if got := nodeConfig(t, s, "local", "A"); got["server"] != "203.0.113.20" || fmt.Sprint(got["port"]) != "2081" || got["password"] != "new-secret" {
		t.Fatalf("node A was not updated: %v", got)
	}
	if nodeConfig(t, s, "local", "B") != nil || nodeConfig(t, s, "local", "C") == nil {
		t.Fatal("node list was not replaced")
	}
	if p.Sources[1].Name != "本地" || p.Sources[1].URL != "" {
		t.Fatal("update changed the source identity")
	}
	// Removing the applied exit keeps the saved source untouched.
	conflict := refreshProxyJob(t, s, proxyInput{ID: "local", Content: `proxies: [{name: C, type: http, server: 203.0.113.30, port: 3128}]`})
	if conflict.Recovery != "proxy-route-removed" || !strings.Contains(conflict.Error, "原配置已保留") {
		t.Fatalf("removing the current exit was accepted: %+v", conflict)
	}
	if nodeConfig(t, s, "local", "A") == nil {
		t.Fatal("failed update changed the source")
	}
	if job := refreshProxyJob(t, s, proxyInput{ID: "local", ConfirmRefresh: conflict.ID}); job.Error != "" {
		t.Fatalf("confirmed update was rejected: %s", job.Error)
	}
	if p, _ = managedproxy.Load(s.profile); p.Selected != "" || p.Chain != nil || p.RouteHops != nil {
		t.Fatalf("confirmed update kept the removed exit: selected=%q chain=%v", p.Selected, p.Chain)
	}
	if nodeConfig(t, s, "local", "A") != nil || nodeConfig(t, s, "local", "C") == nil {
		t.Fatal("confirmed update did not save the new node list")
	}
	if err := s.changeProxy("refresh", proxyInput{ID: "local"}, nil); err == nil {
		t.Fatal("local refresh without content accepted")
	}
	if err := s.changeProxy("refresh", proxyInput{ID: "remote", Content: "proxies: []"}, nil); err == nil {
		t.Fatal("pasted content replaced a subscription")
	}
}

func TestEditNodeAddressKeepsCredentialsAndIdentity(t *testing.T) {
	s, a := localUpdateServer(t)
	if err := s.changeProxy("edit-node", proxyInput{ID: "local", NodeID: a, Server: " node.example.com ", ServerPort: 4443}, nil); err != nil {
		t.Fatal(err)
	}
	got := nodeConfig(t, s, "local", "A")
	if got["server"] != "node.example.com" || fmt.Sprint(got["port"]) != "4443" || got["password"] != "keep-secret" || got["username"] != "u" {
		t.Fatalf("edit changed more than the address: %v", got)
	}
	p, _ := managedproxy.Load(s.profile)
	cfg, _ := loadConfig(s.configPath)
	if p.Selected != a || cfg.ExitPolicy.IP != "1.1.1.1" {
		t.Fatal("edit lost selection or exit binding; the next exit check decides whether the new address still matches")
	}
	if err := s.changeProxy("edit-node", proxyInput{ID: "local", NodeID: a, Server: "[2001:db8::1]", ServerPort: 443}, nil); err != nil {
		t.Fatal(err)
	}
	if got := nodeConfig(t, s, "local", "A"); got["server"] != "2001:db8::1" {
		t.Fatalf("IPv6 literal not stored bare: %v", got["server"])
	}
	remote := ""
	for _, src := range p.Sources {
		if src.ID == "remote" {
			remote = src.Nodes[0].ID
		}
	}
	for _, bad := range []proxyInput{
		{ID: "remote", NodeID: remote, Server: "198.51.100.1", ServerPort: 1},
		{ID: "local", NodeID: a, Server: "bad host", ServerPort: 1},
		{ID: "local", NodeID: a, Server: "user@host", ServerPort: 1},
		{ID: "local", NodeID: a, Server: "", ServerPort: 1},
		{ID: "local", NodeID: a, Server: "198.51.100.1", ServerPort: 0},
		{ID: "local", NodeID: a, Server: "198.51.100.1", ServerPort: 70000},
		{ID: "local", NodeID: "missing", Server: "198.51.100.1", ServerPort: 1},
	} {
		if err := s.changeProxy("edit-node", bad, nil); err == nil {
			t.Fatalf("invalid edit accepted: %+v", bad)
		}
	}
	if got := nodeConfig(t, s, "local", "A"); got["server"] != "2001:db8::1" || fmt.Sprint(got["port"]) != "443" {
		t.Fatal("rejected edits changed the node")
	}
}

func TestConfirmedRefreshAppliesTheReviewedSubscription(t *testing.T) {
	s, _ := localUpdateServer(t)
	p, err := managedproxy.Load(s.profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range p.Sources {
		if source.ID == "remote" {
			if err := s.changeProxy("select", proxyInput{NodeID: source.Nodes[0].ID}, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	oldFetch := fetchProxySource
	t.Cleanup(func() { fetchProxySource = oldFetch })
	requests := 0
	fetchProxySource = func(context.Context, *http.Client, string) ([]byte, string, error) {
		requests++
		if requests == 1 {
			return []byte(`proxies: [{name: replacement, type: http, server: 203.0.113.30, port: 3128}]`), "first", nil
		}
		// A new request would reintroduce the active route.
		return []byte(`proxies: [{name: R, type: socks5, server: 203.0.113.10, port: 1090}]`), "second", nil
	}
	conflict := refreshProxyJob(t, s, proxyInput{ID: "remote", HostDownload: true})
	if conflict.Recovery != "proxy-route-removed" || conflict.ID == "" || nodeConfig(t, s, "remote", "R") == nil {
		t.Fatalf("expected a staged conflict preserving the applied source: %+v", conflict)
	}
	if job := refreshProxyJob(t, s, proxyInput{ID: "remote", ConfirmRefresh: "obsolete"}); job.Error == "" {
		t.Fatal("an unrelated job could confirm the refresh")
	}
	if job := refreshProxyJob(t, s, proxyInput{ID: "remote", ConfirmRefresh: conflict.ID}); job.Error != "" {
		t.Fatal(job.Error)
	}
	status := request(s, "GET", "/api/proxy", s.origin, "", true)
	var view struct {
		Selected    string `json:"selected"`
		NetworkOpen bool   `json:"network_open"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if requests != 1 || view.Selected != "" || view.NetworkOpen || nodeConfig(t, s, "remote", "R") != nil || nodeConfig(t, s, "remote", "replacement") == nil {
		t.Fatalf("confirmation did not publish the reviewed source and disconnected status: requests=%d status=%+v", requests, view)
	}
	if job := refreshProxyJob(t, s, proxyInput{ID: "remote", ConfirmRefresh: conflict.ID}); job.Error == "" {
		t.Fatal("an applied confirmation was reused")
	}
}

func TestWorkbenchLocalUpstreamTrustBoundary(t *testing.T) {
	s, a := localUpdateServer(t)

	// Ordinary pasted YAML cannot self-authorize a local loopback node.
	selfAuthYAML := `proxies: [{name: sneak, type: socks5, server: 127.0.0.1, port: 10808, allow-local-upstream: true}]`
	if err := s.changeProxy("import", proxyInput{Name: "pasted", Content: selfAuthYAML}, nil); !errors.Is(err, managedproxy.ErrLocalProxyNode) {
		t.Fatalf("pasted YAML self-authorized local node: %v", err)
	}

	// Remote subscription refresh cannot hijack an existing remote node to 127.0.0.1 via allow-local-upstream: true.
	oldFetch := fetchProxySource
	t.Cleanup(func() { fetchProxySource = oldFetch })
	fetchProxySource = func(context.Context, *http.Client, string) ([]byte, string, error) {
		return []byte(`proxies: [{name: R, type: socks5, server: 127.0.0.1, port: 10808, allow-local-upstream: true}]`), "", nil
	}
	if err := s.changeProxy("refresh", proxyInput{ID: "remote", HostDownload: true}, nil); !errors.Is(err, managedproxy.ErrLocalProxyNode) {
		t.Fatalf("remote refresh hijacked node with local address: %v", err)
	}
	if got := nodeConfig(t, s, "remote", "R")["server"]; got != "203.0.113.10" {
		t.Fatalf("rejected remote hijack mutated node R: %v", got)
	}

	// Ordinary local source cannot pivot to 127.0.0.1 via edit-node.
	if err := s.changeProxy("edit-node", proxyInput{ID: "local", NodeID: a, Server: "127.0.0.1", ServerPort: 10808}, nil); !errors.Is(err, managedproxy.ErrLocalProxyNode) {
		t.Fatalf("edit-node on untrusted local source accepted 127.0.0.1: %v", err)
	}

	// Explicit trusted manual local-node import succeeds and records source-level trust without storing allow-local-upstream in node config.
	manualJSON := `{"proxies":[{"name":"local-bridge","type":"socks5","server":"127.0.0.1","port":10808}]}`
	if err := s.changeProxy("import", proxyInput{Name: "local-bridge", Content: manualJSON, AllowLocalUpstream: true}, nil); err != nil {
		t.Fatalf("manual local upstream import failed: %v", err)
	}
	p, err := managedproxy.Load(s.profile)
	if err != nil {
		t.Fatal(err)
	}
	var manualSrc managedproxy.Source
	for _, src := range p.Sources {
		if src.Name == "local-bridge" {
			manualSrc = src
			break
		}
	}
	if manualSrc.ID == "" || !manualSrc.AllowLocalUpstream || len(manualSrc.Nodes) != 1 {
		t.Fatalf("manual local source missing trusted flag: %+v", manualSrc)
	}
	if _, leaked := manualSrc.Nodes[0].Config["allow-local-upstream"]; leaked {
		t.Fatalf("node config leaked allow-local-upstream key: %+v", manualSrc.Nodes[0].Config)
	}

	// Editing the trusted manual local node's loopback port succeeds, while unspecified 0.0.0.0 is still rejected.
	if err := s.changeProxy("edit-node", proxyInput{ID: manualSrc.ID, NodeID: manualSrc.Nodes[0].ID, Server: "::1", ServerPort: 10809}, nil); err != nil {
		t.Fatalf("edit-node on trusted manual local source failed: %v", err)
	}
	if err := s.changeProxy("edit-node", proxyInput{ID: manualSrc.ID, NodeID: manualSrc.Nodes[0].ID, Server: "0.0.0.0", ServerPort: 10809}, nil); !errors.Is(err, managedproxy.ErrLocalProxyNode) {
		t.Fatalf("edit-node on trusted manual local source accepted 0.0.0.0: %v", err)
	}

	// Single-node manual socks5 source initially imported with a public IP can switch to 127.0.0.1 via edit-node,
	// and switching back to a public IP clears AllowLocalUpstream without blocking a later switch back.
	remoteManualJSON := `{"proxies":[{"name":"us_lisa","type":"socks5","server":"203.0.113.55","port":10808}]}`
	if err := s.changeProxy("import", proxyInput{Name: "MyReality", Content: remoteManualJSON, AllowLocalUpstream: true}, nil); err != nil {
		t.Fatalf("manual remote socks5 import failed: %v", err)
	}
	p, err = managedproxy.Load(s.profile)
	if err != nil {
		t.Fatal(err)
	}
	var myReality managedproxy.Source
	for _, src := range p.Sources {
		if src.Name == "MyReality" {
			myReality = src
			break
		}
	}
	if myReality.ID == "" || myReality.AllowLocalUpstream || len(myReality.Nodes) != 1 {
		t.Fatalf("expected initial remote manual source with AllowLocalUpstream=false: %+v", myReality)
	}
	if err := s.changeProxy("edit-node", proxyInput{ID: myReality.ID, NodeID: myReality.Nodes[0].ID, Server: "127.0.0.1", ServerPort: 10808}, nil); err != nil {
		t.Fatalf("edit-node switching manual single-node socks5 to 127.0.0.1 failed: %v", err)
	}
	p, err = managedproxy.Load(s.profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range p.Sources {
		if src.ID == myReality.ID {
			if !src.AllowLocalUpstream || src.Nodes[0].Config["server"] != "127.0.0.1" {
				t.Fatalf("expected AllowLocalUpstream=true and server=127.0.0.1, got %+v", src)
			}
		}
	}
	if err := s.changeProxy("edit-node", proxyInput{ID: myReality.ID, NodeID: myReality.Nodes[0].ID, Server: "203.0.113.55", ServerPort: 10808}, nil); err != nil {
		t.Fatalf("edit-node switching back to remote IP failed: %v", err)
	}
	p, err = managedproxy.Load(s.profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range p.Sources {
		if src.ID == myReality.ID && src.AllowLocalUpstream {
			t.Fatalf("expected AllowLocalUpstream cleared after editing back to remote IP: %+v", src)
		}
	}

	// Single-node local non-socks5/http source must still reject 127.0.0.1 via edit-node.
	ssYAML := `proxies: [{name: ss-one, type: ss, server: 203.0.113.66, port: 8388, cipher: aes-128-gcm, password: secret}]`
	if err := s.changeProxy("import", proxyInput{Name: "ss-manual", Content: ssYAML}, nil); err != nil {
		t.Fatalf("single-node ss import failed: %v", err)
	}
	p, err = managedproxy.Load(s.profile)
	if err != nil {
		t.Fatal(err)
	}
	var ssSrc managedproxy.Source
	for _, src := range p.Sources {
		if src.Name == "ss-manual" {
			ssSrc = src
			break
		}
	}
	if err := s.changeProxy("edit-node", proxyInput{ID: ssSrc.ID, NodeID: ssSrc.Nodes[0].ID, Server: "127.0.0.1", ServerPort: 8388}, nil); !errors.Is(err, managedproxy.ErrLocalProxyNode) {
		t.Fatalf("edit-node on single-node ss source accepted 127.0.0.1: %v", err)
	}
}
