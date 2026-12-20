package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	secret := "super-secret-key-for-testing-123456"
	plain := []byte(`{"mode":"forward","url":"https://example.com","msg":"你好世界"}`)

	enc, err := EncryptPayload(secret, plain)
	if err != nil {
		t.Fatalf("EncryptPayload failed: %v", err)
	}
	dec, err := DecryptPayload(secret, enc)
	if err != nil {
		t.Fatalf("DecryptPayload failed: %v", err)
	}
	if !bytes.Equal(plain, dec) {
		t.Fatalf("round-trip mismatch: got %q, want %q", dec, plain)
	}

	// Wrong secret must fail GCM verification.
	if _, err := DecryptPayload("wrong-secret", enc); err == nil {
		t.Fatal("expected decryption failure with wrong secret")
	}

	// Wire layout check: base64 decoded length == 12 (IV) + 16 (tag) + len(plain).
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	wantLen := 12 + 16 + len(plain)
	if len(raw) != wantLen {
		t.Fatalf("wire length mismatch: got %d, want %d", len(raw), wantLen)
	}
}

func TestEnvelopeSignVerify(t *testing.T) {
	secret := "hmac-test-secret-0123456789"
	now := time.Now()
	req := RequestEnvelope{Mode: "ping"}

	wire, auth, err := EncodeEnvelope(secret, req, true, now)
	if err != nil {
		t.Fatalf("EncodeEnvelope failed: %v", err)
	}

	var decoded RequestEnvelope
	if err := VerifyAndDecodeEnvelope(secret, auth, wire, &decoded, now); err != nil {
		t.Fatalf("VerifyAndDecodeEnvelope failed: %v", err)
	}
	if decoded.Mode != "ping" {
		t.Fatalf("unexpected mode: %q", decoded.Mode)
	}

	// Tampered signature rejected.
	badAuth := auth
	badAuth.Signature = strings.Repeat("0", 64)
	if err := VerifyAndDecodeEnvelope(secret, badAuth, wire, &decoded, now); err == nil {
		t.Fatal("expected HMAC mismatch error")
	}

	// Expired timestamp rejected.
	if err := VerifyAndDecodeEnvelope(secret, auth, wire, &decoded, now.Add(10*time.Minute)); err == nil {
		t.Fatal("expected timestamp skew error")
	}
}

func TestClientAndLocalServerEndToEnd(t *testing.T) {
	secret := "end-to-end-shared-secret-987654"

	// Mock upstream target.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream-Seen-Method", r.Method)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path":   r.URL.Path,
			"query":  r.URL.RawQuery,
			"body":   string(body),
			"custom": r.Header.Get("X-Custom"),
		})
	}))
	defer upstream.Close()

	// Mock PHP relay implementing server/relay.php contract.
	mockRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		auth := AuthHeaders{
			Timestamp: r.Header.Get(HeaderTimestamp),
			Nonce:     r.Header.Get(HeaderNonce),
			Encrypted: r.Header.Get(HeaderEncrypted),
			Signature: r.Header.Get(HeaderSignature),
		}
		var req RequestEnvelope
		if err := VerifyAndDecodeEnvelope(secret, auth, wire, &req, time.Now()); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "auth_failed", "message": err.Error()})
			return
		}
		encrypt := auth.Encrypted == "1"

		var respEnv ResponseEnvelope
		if req.Mode == "ping" {
			respEnv = ResponseEnvelope{
				Ok:         true,
				Version:    "1.0.0",
				PHPVersion: "8.3.0-mock",
				ServerTime: time.Now().Unix(),
				Curl:       true,
				OpenSSL:    true,
			}
		} else {
			reqBody, _ := base64.StdEncoding.DecodeString(req.Body)
			upReq, _ := http.NewRequest(req.Method, req.URL, bytes.NewReader(reqBody))
			for k, vals := range req.Headers {
				for _, v := range vals {
					upReq.Header.Add(k, v)
				}
			}
			upRes, err := http.DefaultClient.Do(upReq)
			if err != nil {
				t.Errorf("mock relay upstream call failed: %v", err)
				return
			}
			defer upRes.Body.Close()
			upBody, _ := io.ReadAll(upRes.Body)
			respEnv = ResponseEnvelope{
				Ok:        true,
				Status:    upRes.StatusCode,
				FinalURL:  upRes.Request.URL.String(),
				ElapsedMs: 5,
				Headers:   upRes.Header,
				Body:      base64.StdEncoding.EncodeToString(upBody),
				BodyBytes: len(upBody),
			}
		}

		outWire, outAuth, err := EncodeEnvelope(secret, respEnv, encrypt, time.Now())
		if err != nil {
			t.Errorf("mock encode failed: %v", err)
			return
		}
		w.Header().Set(HeaderTimestamp, outAuth.Timestamp)
		w.Header().Set(HeaderNonce, outAuth.Nonce)
		w.Header().Set(HeaderEncrypted, outAuth.Encrypted)
		w.Header().Set(HeaderSignature, outAuth.Signature)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(outWire)
	}))
	defer mockRelay.Close()

	profile := Profile{
		ID:              "test",
		Name:            "Mock PHP",
		Endpoint:        mockRelay.URL,
		Secret:          secret,
		Encrypt:         true,
		TimeoutSec:      10,
		FollowRedirects: true,
	}

	// Test Ping.
	client, err := NewClient(profile)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	ping := client.Ping(context.Background())
	if !ping.Ok || ping.PHPVersion != "8.3.0-mock" {
		t.Fatalf("unexpected ping result: %+v", ping)
	}

	// Start local gateway server on ephemeral port.
	srv := NewServer(nil)
	if err := srv.Start("127.0.0.1:0", profile); err != nil {
		t.Fatalf("srv.Start failed: %v", err)
	}
	defer func() {
		_ = srv.Stop(context.Background())
	}()

	addr := srv.Status().ListenAddr

	// Test gateway query mode.
	gwReq, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/__relay/proxy?url="+upstream.URL+"/hello?a=1", strings.NewReader("payload"))
	gwReq.Header.Set("X-Custom", "relay-ok")
	gwRes, err := http.DefaultClient.Do(gwReq)
	if err != nil {
		t.Fatalf("gateway request failed: %v", err)
	}
	defer gwRes.Body.Close()
	if gwRes.StatusCode != http.StatusOK {
		t.Fatalf("unexpected gateway status: %d", gwRes.StatusCode)
	}
	if gwRes.Header.Get("X-Upstream-Seen-Method") != http.MethodPost {
		t.Fatalf("upstream did not receive POST method")
	}
	var payload map[string]any
	if err := json.NewDecoder(gwRes.Body).Decode(&payload); err != nil {
		t.Fatalf("decode gateway response: %v", err)
	}
	if payload["path"] != "/hello" || payload["query"] != "a=1" || payload["body"] != "payload" || payload["custom"] != "relay-ok" {
		t.Fatalf("unexpected echoed payload: %+v", payload)
	}

	// Test gateway path-prefix mode.
	trimmed := strings.TrimPrefix(upstream.URL, "http://")
	prefixRes, err := http.Get("http://" + addr + "/__relay/r/http/" + trimmed + "/prefix/test?k=v")
	if err != nil {
		t.Fatalf("prefix request failed: %v", err)
	}
	defer prefixRes.Body.Close()
	if prefixRes.StatusCode != http.StatusOK {
		t.Fatalf("unexpected prefix status: %d", prefixRes.StatusCode)
	}

	// Test CONNECT returns honest 501.
	connReq, _ := http.NewRequest(http.MethodConnect, "http://"+addr, nil)
	connReq.Host = "example.com:443"
	connRes, err := http.DefaultClient.Do(connReq)
	if err != nil {
		t.Fatalf("connect test failed: %v", err)
	}
	defer connRes.Body.Close()
	if connRes.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 for CONNECT, got %d", connRes.StatusCode)
	}

	st := srv.Status()
	if st.TotalRequests != 3 || st.FailedRequests != 1 {
		t.Fatalf("unexpected server counters: %+v", st)
	}
}

func TestConnectMITMEndToEnd(t *testing.T) {
	secret := "mitm-test-secret-0123456789"

	// Mock HTTPS upstream.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"scheme": "https",
			"path":   r.URL.Path,
			"query":  r.URL.RawQuery,
		})
	}))
	defer upstream.Close()

	// Mock PHP relay forwarding to the TLS upstream.
	upClient := upstream.Client()
	mockRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		auth := AuthHeaders{
			Timestamp: r.Header.Get(HeaderTimestamp),
			Nonce:     r.Header.Get(HeaderNonce),
			Encrypted: r.Header.Get(HeaderEncrypted),
			Signature: r.Header.Get(HeaderSignature),
		}
		var req RequestEnvelope
		if err := VerifyAndDecodeEnvelope(secret, auth, wire, &req, time.Now()); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		upReq, _ := http.NewRequest(req.Method, req.URL, nil)
		upRes, err := upClient.Do(upReq)
		if err != nil {
			t.Errorf("upstream TLS call failed: %v", err)
			return
		}
		defer upRes.Body.Close()
		upBody, _ := io.ReadAll(upRes.Body)
		respEnv := ResponseEnvelope{
			Ok:        true,
			Status:    upRes.StatusCode,
			FinalURL:  req.URL,
			ElapsedMs: 3,
			Headers:   upRes.Header,
			Body:      base64.StdEncoding.EncodeToString(upBody),
			BodyBytes: len(upBody),
		}
		outWire, outAuth, err := EncodeEnvelope(secret, respEnv, auth.Encrypted == "1", time.Now())
		if err != nil {
			t.Errorf("encode failed: %v", err)
			return
		}
		w.Header().Set(HeaderTimestamp, outAuth.Timestamp)
		w.Header().Set(HeaderNonce, outAuth.Nonce)
		w.Header().Set(HeaderEncrypted, outAuth.Encrypted)
		w.Header().Set(HeaderSignature, outAuth.Signature)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(outWire)
	}))
	defer mockRelay.Close()

	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateCA failed: %v", err)
	}

	profile := Profile{
		ID:              "mitm",
		Name:            "Mock MITM",
		Endpoint:        mockRelay.URL,
		Secret:          secret,
		Encrypt:         true,
		TimeoutSec:      10,
		FollowRedirects: true,
	}

	srv := NewServer(nil)
	if err := srv.StartWithOptions("127.0.0.1:0", profile, ServerOptions{
		EnableConnectMITM: true,
		CA:                ca,
	}); err != nil {
		t.Fatalf("StartWithOptions failed: %v", err)
	}
	defer func() {
		_ = srv.Stop(context.Background())
	}()

	proxyURL, _ := url.Parse("http://" + srv.Status().ListenAddr)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("failed to append local CA cert to pool")
	}
	proxiedClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: pool,
			},
		},
	}

	res, err := proxiedClient.Get(upstream.URL + "/secure/ping?ok=1")
	if err != nil {
		t.Fatalf("proxied HTTPS GET failed: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("unexpected HTTPS status: %d", res.StatusCode)
	}
	var got map[string]any
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got["path"] != "/secure/ping" || got["query"] != "ok=1" {
		t.Fatalf("unexpected tunneled payload: %+v", got)
	}
}

func newNamedMockRelay(t *testing.T, secret, name string, fail bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"ok":false,"error":"node_down","message":"simulated failure"}`))
			return
		}
		wire, _ := io.ReadAll(r.Body)
		auth := AuthHeaders{
			Timestamp: r.Header.Get(HeaderTimestamp),
			Nonce:     r.Header.Get(HeaderNonce),
			Encrypted: r.Header.Get(HeaderEncrypted),
			Signature: r.Header.Get(HeaderSignature),
		}
		var req RequestEnvelope
		if err := VerifyAndDecodeEnvelope(secret, auth, wire, &req, time.Now()); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body := []byte(`{"served_by":"` + name + `"}`)
		respEnv := ResponseEnvelope{
			Ok:        true,
			Status:    http.StatusOK,
			FinalURL:  req.URL,
			ElapsedMs: 4,
			Headers:   map[string][]string{"Content-Type": {"application/json"}},
			Body:      base64.StdEncoding.EncodeToString(body),
			BodyBytes: len(body),
		}
		outWire, outAuth, err := EncodeEnvelope(secret, respEnv, auth.Encrypted == "1", time.Now())
		if err != nil {
			t.Errorf("encode failed: %v", err)
			return
		}
		w.Header().Set(HeaderTimestamp, outAuth.Timestamp)
		w.Header().Set(HeaderNonce, outAuth.Nonce)
		w.Header().Set(HeaderEncrypted, outAuth.Encrypted)
		w.Header().Set(HeaderSignature, outAuth.Signature)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(outWire)
	}))
}

func TestPoolRoundRobinAndFailover(t *testing.T) {
	secret := "pool-secret-0123456789abcdef"
	nodeA := newNamedMockRelay(t, secret, "node-a", false)
	defer nodeA.Close()
	nodeB := newNamedMockRelay(t, secret, "node-b", false)
	defer nodeB.Close()

	profiles := []Profile{
		{ID: "a", Name: "Node A", Endpoint: nodeA.URL, Secret: secret, Encrypt: true, TimeoutSec: 5, FollowRedirects: true},
		{ID: "b", Name: "Node B", Endpoint: nodeB.URL, Secret: secret, Encrypt: true, TimeoutSec: 5, FollowRedirects: true},
	}

	// 1. Round-robin alternates A -> B -> A -> B
	pool, err := NewNodePool(profiles, "a", RoutingRoundRobin)
	if err != nil {
		t.Fatalf("NewNodePool failed: %v", err)
	}
	seen := make([]string, 0, 4)
	for i := 0; i < 4; i++ {
		out, err := pool.Forward(context.Background(), ForwardRequest{Method: http.MethodGet, URL: "https://example.com"})
		if err != nil {
			t.Fatalf("RR forward %d failed: %v", i, err)
		}
		seen = append(seen, out.NodeID)
	}
	if strings.Join(seen, ",") != "a,b,a,b" {
		t.Fatalf("expected round-robin order a,b,a,b, got %s", strings.Join(seen, ","))
	}

	// 2. Failover automatically falls back from failing Node A to healthy Node B
	deadA := newNamedMockRelay(t, secret, "dead-a", true)
	defer deadA.Close()
	foProfiles := []Profile{
		{ID: "a", Name: "Dead A", Endpoint: deadA.URL, Secret: secret, Encrypt: true, TimeoutSec: 5, FollowRedirects: true},
		{ID: "b", Name: "Backup B", Endpoint: nodeB.URL, Secret: secret, Encrypt: true, TimeoutSec: 5, FollowRedirects: true},
	}
	foPool, err := NewNodePool(foProfiles, "a", RoutingFailover)
	if err != nil {
		t.Fatalf("NewNodePool failover failed: %v", err)
	}
	out, err := foPool.Forward(context.Background(), ForwardRequest{Method: http.MethodGet, URL: "https://example.com"})
	if err != nil {
		t.Fatalf("failover forward failed: %v", err)
	}
	if out.NodeID != "b" || !out.FailedOver || out.Attempts != 2 {
		t.Fatalf("unexpected failover outcome: %+v", out)
	}
	if out.WireReqBytes == 0 || out.WireResBytes == 0 {
		t.Fatalf("expected real wire traffic bytes recorded, got in=%d out=%d", out.WireReqBytes, out.WireResBytes)
	}
}

func TestRoutingRulesMatchingAndExecution(t *testing.T) {
	rules := []RoutingRule{
		{ID: "r1", Pattern: "disabled.example.com", Action: RuleActionBlock, Enabled: false},
		{ID: "r2", Pattern: "*.baidu.com", Action: RuleActionDirect, Enabled: true},
		{ID: "r3", Pattern: "192.168.0.0/16", Action: RuleActionDirect, Enabled: true},
		{ID: "r4", Pattern: "api.github.com", Action: RuleActionNode, NodeID: "b", Enabled: true},
		{ID: "r5", Pattern: "blocked.test", Action: RuleActionBlock, Enabled: true},
	}

	cases := []struct {
		target string
		want   string
		nodeID string
	}{
		{"https://www.baidu.com/s?wd=go", RuleActionDirect, ""},
		{"https://baidu.com:443/", RuleActionDirect, ""},
		{"http://192.168.1.42:8080/admin", RuleActionDirect, ""},
		{"https://api.github.com/zen", RuleActionNode, "b"},
		{"https://blocked.test/foo", RuleActionBlock, ""},
		{"https://disabled.example.com/", "default", ""},
		{"https://example.org/hello", "default", ""},
	}
	for _, tc := range cases {
		m := MatchRule(rules, tc.target)
		if m.Action != tc.want || m.NodeID != tc.nodeID {
			t.Fatalf("MatchRule(%q) = {action:%q node:%q}, want {action:%q node:%q}", tc.target, m.Action, m.NodeID, tc.want, tc.nodeID)
		}
	}

	// End-to-end execution check: pinned rule routes to Node B even when active is Node A; direct rule bypasses relay; block returns 403.
	secret := "rule-e2e-secret-0123456789"
	nodeA := newNamedMockRelay(t, secret, "node-a", false)
	defer nodeA.Close()
	nodeB := newNamedMockRelay(t, secret, "node-b", false)
	defer nodeB.Close()

	directTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("DIRECT_OK"))
	}))
	defer directTarget.Close()
	dtHost := ExtractHost(directTarget.URL)

	profiles := []Profile{
		{ID: "a", Name: "Node A", Endpoint: nodeA.URL, Secret: secret, Encrypt: true, TimeoutSec: 5, FollowRedirects: true},
		{ID: "b", Name: "Node B", Endpoint: nodeB.URL, Secret: secret, Encrypt: true, TimeoutSec: 5, FollowRedirects: true},
	}
	pool, err := NewNodePool(profiles, "a", RoutingSingle)
	if err != nil {
		t.Fatalf("NewNodePool failed: %v", err)
	}
	srv := NewServer(nil)
	if err := srv.StartWithOptions("127.0.0.1:0", profiles[0], ServerOptions{
		Pool: pool,
		Rules: []RoutingRule{
			{ID: "d", Pattern: dtHost, Action: RuleActionDirect, Enabled: true},
			{ID: "p", Pattern: "pinned.example.com", Action: RuleActionNode, NodeID: "b", Enabled: true},
			{ID: "x", Pattern: "deny.example.com", Action: RuleActionBlock, Enabled: true},
		},
	}); err != nil {
		t.Fatalf("StartWithOptions failed: %v", err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()
	base := "http://" + srv.Status().ListenAddr

	// 1. Direct
	r1, err := http.Get(base + "/__relay/proxy?url=" + directTarget.URL + "/check")
	if err != nil {
		t.Fatalf("direct GET failed: %v", err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if r1.StatusCode != 200 || string(b1) != "DIRECT_OK" || r1.Header.Get("X-Relay-Node") != "direct" {
		t.Fatalf("unexpected direct response: status=%d node=%s body=%s", r1.StatusCode, r1.Header.Get("X-Relay-Node"), b1)
	}

	// 2. Pinned to Node B (even though active is Node A)
	r2, err := http.Get(base + "/__relay/proxy?url=https://pinned.example.com/item")
	if err != nil {
		t.Fatalf("pinned GET failed: %v", err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != 200 || !strings.Contains(string(b2), "node-b") {
		t.Fatalf("expected pinned node-b response, got status=%d body=%s", r2.StatusCode, b2)
	}

	// 3. Blocked
	r3, err := http.Get(base + "/__relay/proxy?url=https://deny.example.com/")
	if err != nil {
		t.Fatalf("blocked GET failed: %v", err)
	}
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked rule, got %d", r3.StatusCode)
	}
}

func TestAntiLoopAndProxyBypass(t *testing.T) {
	profiles := []Profile{
		{ID: "n1", Name: "Node 1", Endpoint: "https://relay-a.example.net/relay.php", Secret: "s1"},
		{ID: "n2", Name: "Node 2", Endpoint: "https://relay-b.example.org:8443/api/relay.php", Secret: "s2"},
	}
	rules := []RoutingRule{
		{ID: "d1", Pattern: "*.baidu.com", Action: RuleActionDirect, Enabled: true},
		{ID: "d2", Pattern: "192.168.0.0/16", Action: RuleActionDirect, Enabled: true}, // CIDR skipped in Windows ProxyOverride
		{ID: "x1", Pattern: "blocked.com", Action: RuleActionBlock, Enabled: true},
	}

	bypass := BuildProxyBypass(profiles, rules)
	for _, must := range []string{"localhost", "127.*", "192.168.*", "relay-a.example.net", "relay-b.example.org", "*.baidu.com", "baidu.com"} {
		if !strings.Contains(bypass, must) {
			t.Fatalf("expected bypass list %q to contain %q", bypass, must)
		}
	}
	if strings.Contains(bypass, "192.168.0.0/16") || strings.Contains(bypass, "blocked.com") {
		t.Fatalf("bypass list should not contain CIDR or blocked rules: %q", bypass)
	}

	// Self-loop detection returns 508 Loop Detected.
	secret := "loop-test-secret-0123456789"
	mockRelay := newNamedMockRelay(t, secret, "node-a", false)
	defer mockRelay.Close()
	srv := NewServer(nil)
	if err := srv.Start("127.0.0.1:0", Profile{ID: "a", Name: "A", Endpoint: mockRelay.URL, Secret: secret, Encrypt: true, TimeoutSec: 5}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()

	addr := srv.Status().ListenAddr
	if !srv.isSelfLoopHost(addr) || !srv.isSelfLoopHost("http://"+addr+"/__relay/health") {
		t.Fatalf("expected isSelfLoopHost to detect %s", addr)
	}
	if srv.isSelfLoopHost("127.0.0.1:9999") {
		t.Fatal("different port should not be flagged as self-loop")
	}

	r, err := http.Get("http://" + addr + "/__relay/proxy?url=http://" + addr + "/__relay/health")
	if err != nil {
		t.Fatalf("loop GET failed: %v", err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusLoopDetected {
		t.Fatalf("expected 508 Loop Detected, got %d", r.StatusCode)
	}
}
