package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxLocalRequestBytes = 8 * 1024 * 1024 // 8 MiB
	maxLogEntries        = 200
	maxSpeedHistory      = 30 // last 30 seconds of live traffic speed points
)

// SpeedPoint captures a 1-second throughput sample.
type SpeedPoint struct {
	Time    string `json:"time"`
	UpBps   int64  `json:"up_bps"`
	DownBps int64  `json:"down_bps"`
	ReqRate int64  `json:"req_rate"`
}

// LogEntry captures a single request processed by the local relay server.
type LogEntry struct {
	ID         int64  `json:"id"`
	Time       string `json:"time"`
	Mode       string `json:"mode"` // gateway | proxy | https-tun | connect
	Method     string `json:"method"`
	TargetURL  string `json:"target_url"`
	NodeName   string `json:"node_name,omitempty"`
	FailedOver bool   `json:"failed_over,omitempty"`
	Status     int    `json:"status"`
	DurationMs int64  `json:"duration_ms"`
	BytesIn    int    `json:"bytes_in"`
	BytesOut   int    `json:"bytes_out"`
	Error      string `json:"error,omitempty"`
}

// ServerOptions configures optional local proxy, routing rules, and multi-node capabilities.
type ServerOptions struct {
	EnableConnectMITM bool
	CA                *LocalCA
	Pool              *NodePool
	Rules             []RoutingRule
}

// ServerStatus reports live state, real-time traffic speeds, and per-node metrics.
type ServerStatus struct {
	Running           bool          `json:"running"`
	ListenAddr        string        `json:"listen_addr"`
	ProfileID         string        `json:"profile_id"`
	ProfileName       string        `json:"profile_name"`
	Endpoint          string        `json:"endpoint"`
	Encrypted         bool          `json:"encrypted"`
	EnableConnectMITM bool          `json:"enable_connect_mitm"`
	RoutingMode       string        `json:"routing_mode"`
	TotalRequests     int64         `json:"total_requests"`
	FailedRequests    int64         `json:"failed_requests"`
	FailoverCount     int64         `json:"failover_count"`
	TotalBytesIn      int64         `json:"total_bytes_in"`
	TotalBytesOut     int64         `json:"total_bytes_out"`
	UpSpeedBps        int64         `json:"up_speed_bps"`
	DownSpeedBps      int64         `json:"down_speed_bps"`
	ReqPerSec         int64         `json:"req_per_sec"`
	SpeedHistory      []SpeedPoint  `json:"speed_history"`
	Nodes             []NodeMetrics `json:"nodes"`
	StartedAt         string        `json:"started_at,omitempty"`
}

// Server exposes a local HTTP gateway and optional HTTPS CONNECT proxy backed by one or more relay.php nodes.
type Server struct {
	mu          sync.RWMutex
	running     bool
	listener    net.Listener
	httpSrv     *http.Server
	pool        *NodePool
	addr        string
	started     time.Time
	connectMITM bool
	ca          *LocalCA
	rules       []RoutingRule
	directHTTP  *http.Client
	onLog       func(LogEntry)
	onStats     func(ServerStatus)
	stopStats   chan struct{}

	logs         []LogEntry
	speedHistory []SpeedPoint
	upSpeedBps   atomic.Int64
	downSpeedBps atomic.Int64
	reqPerSec    atomic.Int64

	seq           atomic.Int64
	totalReq      atomic.Int64
	failedReq     atomic.Int64
	failoverCount atomic.Int64
	bytesIn       atomic.Int64
	bytesOut      atomic.Int64
}

// NewServer creates a local relay server instance.
func NewServer(onLog func(LogEntry)) *Server {
	return &Server{
		onLog:        onLog,
		logs:         make([]LogEntry, 0, maxLogEntries),
		speedHistory: make([]SpeedPoint, 0, maxSpeedHistory),
		directHTTP: &http.Client{
			Timeout: 30 * time.Second,
			// Critical anti-loop: direct bypass requests NEVER read OS/env proxy settings.
			Transport: &http.Transport{
				Proxy:               nil,
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     60 * time.Second,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// SetStatsCallback installs a callback invoked every second with live traffic speeds and node telemetry.
func (s *Server) SetStatsCallback(cb func(ServerStatus)) {
	s.mu.Lock()
	s.onStats = cb
	s.mu.Unlock()
}

// Start binds listenAddr and begins forwarding requests through profile (without CONNECT termination).
func (s *Server) Start(listenAddr string, profile Profile) error {
	return s.StartWithOptions(listenAddr, profile, ServerOptions{})
}

// StartWithOptions binds listenAddr with optional multi-node pool and HTTPS CONNECT termination.
func (s *Server) StartWithOptions(listenAddr string, profile Profile, opts ServerOptions) error {
	listenAddr = strings.TrimSpace(listenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:18080"
	}
	if opts.EnableConnectMITM && opts.CA == nil {
		return errors.New("local CA is required when HTTPS CONNECT termination is enabled")
	}

	pool := opts.Pool
	if pool == nil {
		var err error
		pool, err = NewSingleNodePool(profile)
		if err != nil {
			return err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return errors.New("local relay server is already running")
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}

	stopStats := make(chan struct{})
	s.pool = pool
	s.listener = ln
	s.httpSrv = httpSrv
	s.addr = ln.Addr().String()
	s.started = time.Now()
	s.connectMITM = opts.EnableConnectMITM
	s.ca = opts.CA
	if opts.Rules != nil {
		cp := make([]RoutingRule, len(opts.Rules))
		copy(cp, opts.Rules)
		s.rules = cp
	}
	s.stopStats = stopStats
	s.running = true

	go s.runStatsTicker(stopStats)

	go func() {
		err := httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.appendLog(LogEntry{
				Time:   time.Now().Format("15:04:05"),
				Mode:   "system",
				Method: "SERVE",
				Error:  err.Error(),
			})
		}
		s.mu.Lock()
		s.running = false
		if s.stopStats == stopStats {
			close(stopStats)
			s.stopStats = nil
		}
		s.mu.Unlock()
	}()

	return nil
}

func (s *Server) runStatsTicker(stopCh <-chan struct{}) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	prevIn := s.bytesIn.Load()
	prevOut := s.bytesOut.Load()
	prevReq := s.totalReq.Load()

	for {
		select {
		case <-stopCh:
			s.upSpeedBps.Store(0)
			s.downSpeedBps.Store(0)
			s.reqPerSec.Store(0)
			return
		case now := <-ticker.C:
			curIn := s.bytesIn.Load()
			curOut := s.bytesOut.Load()
			curReq := s.totalReq.Load()

			up := curIn - prevIn
			down := curOut - prevOut
			rr := curReq - prevReq
			if up < 0 {
				up = 0
			}
			if down < 0 {
				down = 0
			}
			if rr < 0 {
				rr = 0
			}
			prevIn, prevOut, prevReq = curIn, curOut, curReq

			s.upSpeedBps.Store(up)
			s.downSpeedBps.Store(down)
			s.reqPerSec.Store(rr)

			pt := SpeedPoint{
				Time:    now.Format("15:04:05"),
				UpBps:   up,
				DownBps: down,
				ReqRate: rr,
			}

			s.mu.Lock()
			if len(s.speedHistory) >= maxSpeedHistory {
				copy(s.speedHistory, s.speedHistory[1:])
				s.speedHistory[len(s.speedHistory)-1] = pt
			} else {
				s.speedHistory = append(s.speedHistory, pt)
			}
			cb := s.onStats
			s.mu.Unlock()

			if cb != nil {
				cb(s.Status())
			}
		}
	}
}

// UpdatePool hot-replaces the active node pool and routing strategy without restarting the listener.
func (s *Server) UpdatePool(pool *NodePool) {
	if pool == nil {
		return
	}
	s.mu.Lock()
	s.pool = pool
	s.mu.Unlock()
}

// UpdateRules hot-replaces domain routing rules without restarting the listener.
func (s *Server) UpdateRules(rules []RoutingRule) {
	cp := make([]RoutingRule, len(rules))
	copy(cp, rules)
	s.mu.Lock()
	s.rules = cp
	s.mu.Unlock()
}

func (s *Server) matchTarget(target string) RuleMatch {
	s.mu.RLock()
	rules := s.rules
	s.mu.RUnlock()
	return MatchRule(rules, target)
}

// isSelfLoopHost checks whether target points to this local gateway listener itself (hard loop block).
func (s *Server) isSelfLoopHost(target string) bool {
	s.mu.RLock()
	listenAddr := s.addr
	s.mu.RUnlock()
	if listenAddr == "" {
		return false
	}
	_, lPort, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return false
	}
	raw := strings.TrimSpace(target)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			tPort := u.Port()
			if tPort == "" {
				if strings.EqualFold(u.Scheme, "https") {
					tPort = "443"
				} else {
					tPort = "80"
				}
			}
			tHost := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
			if tPort == lPort && (tHost == "127.0.0.1" || tHost == "localhost" || tHost == "::1") {
				return true
			}
		}
		return false
	}
	tHost, tPort, err := net.SplitHostPort(raw)
	if err != nil {
		return false
	}
	tHost = strings.ToLower(strings.Trim(tHost, "[]"))
	return tPort == lPort && (tHost == "127.0.0.1" || tHost == "localhost" || tHost == "::1")
}

func extractHostAndPort(target, defaultScheme string) (string, string) {
	raw := strings.TrimSpace(target)
	if raw == "" {
		return "", ""
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", ""
		}
		port := u.Port()
		if port == "" {
			if strings.EqualFold(u.Scheme, "https") {
				port = "443"
			} else {
				port = "80"
			}
		}
		return strings.ToLower(strings.Trim(u.Hostname(), "[]")), port
	}
	if idx := strings.IndexByte(raw, '/'); idx >= 0 {
		raw = raw[:idx]
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.Trim(h, "[]")), p
	}
	port := "80"
	if defaultScheme == "https" {
		port = "443"
	}
	return strings.ToLower(strings.Trim(raw, "[]")), port
}

// isRelayNodeHost returns true if target matches any configured relay.php node host+port (Layer 3 anti-loop).
func (s *Server) isRelayNodeHost(target string) bool {
	tHost, tPort := extractHostAndPort(target, "https")
	if tHost == "" {
		return false
	}
	pool := s.currentPool()
	if pool == nil {
		return false
	}
	for _, n := range pool.Stats() {
		nHost, nPort := extractHostAndPort(n.Endpoint, "https")
		if nHost == tHost && nPort == tPort {
			return true
		}
	}
	return false
}

// Stop gracefully shuts down the local listener and background metrics ticker.
func (s *Server) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.running || s.httpSrv == nil {
		s.mu.Unlock()
		return nil
	}
	srv := s.httpSrv
	stopStats := s.stopStats
	s.running = false
	s.httpSrv = nil
	s.listener = nil
	s.stopStats = nil
	s.mu.Unlock()

	if stopStats != nil {
		close(stopStats)
	}
	s.upSpeedBps.Store(0)
	s.downSpeedBps.Store(0)
	s.reqPerSec.Store(0)

	return srv.Shutdown(ctx)
}

// SetConnectMITM toggles HTTPS CONNECT termination live without restarting the listener.
func (s *Server) SetConnectMITM(enabled bool, ca *LocalCA) error {
	if enabled && ca == nil {
		return errors.New("local CA is required when HTTPS CONNECT termination is enabled")
	}
	s.mu.Lock()
	s.connectMITM = enabled
	if ca != nil {
		s.ca = ca
	}
	s.mu.Unlock()
	return nil
}

// Status returns a snapshot of the server state, live speeds, and per-node telemetry.
func (s *Server) Status() ServerStatus {
	s.mu.RLock()
	pool := s.pool
	hist := make([]SpeedPoint, len(s.speedHistory))
	copy(hist, s.speedHistory)
	st := ServerStatus{
		Running:           s.running,
		ListenAddr:        s.addr,
		EnableConnectMITM: s.connectMITM,
		TotalRequests:     s.totalReq.Load(),
		FailedRequests:    s.failedReq.Load(),
		FailoverCount:     s.failoverCount.Load(),
		TotalBytesIn:      s.bytesIn.Load(),
		TotalBytesOut:     s.bytesOut.Load(),
		UpSpeedBps:        s.upSpeedBps.Load(),
		DownSpeedBps:      s.downSpeedBps.Load(),
		ReqPerSec:         s.reqPerSec.Load(),
		SpeedHistory:      hist,
		RoutingMode:       RoutingSingle,
	}
	if s.running && !s.started.IsZero() {
		st.StartedAt = s.started.Format(time.RFC3339)
	}
	s.mu.RUnlock()

	if pool != nil {
		st.RoutingMode = pool.Mode()
		st.Nodes = pool.Stats()
		if p, ok := pool.ActiveProfile(); ok {
			st.ProfileID = p.ID
			st.ProfileName = p.Name
			st.Endpoint = p.Endpoint
			st.Encrypted = p.Encrypt
		}
	}
	return st
}

// Logs returns a copy of recent log entries (newest last).
func (s *Server) Logs() []LogEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]LogEntry, len(s.logs))
	copy(out, s.logs)
	return out
}

// ClearLogs empties the in-memory log buffer.
func (s *Server) ClearLogs() {
	s.mu.Lock()
	s.logs = s.logs[:0]
	s.mu.Unlock()
}

// ServeHTTP handles gateway requests, plain HTTP proxy requests, CONNECT termination, and local health probes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Local health & live telemetry endpoint.
	if r.URL.Path == "/__relay/health" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(s.Status())
		return
	}

	// 2. HTTPS CONNECT handling (anti-loop guards first, then routing rules: direct / block / pinned / pool).
	if r.Method == http.MethodConnect {
		if s.isSelfLoopHost(r.Host) {
			s.totalReq.Add(1)
			s.failedReq.Add(1)
			s.appendLog(LogEntry{
				Time:      time.Now().Format("15:04:05"),
				Mode:      "loop-guard",
				Method:    r.Method,
				TargetURL: r.Host,
				NodeName:  "防环",
				Status:    http.StatusLoopDetected,
				Error:     "blocked self-loop to local gateway",
			})
			writeJSONError(w, http.StatusLoopDetected, "loop_detected", "Self-loop to local relay gateway blocked.")
			return
		}
		if s.isRelayNodeHost(r.Host) {
			// Anti-loop Layer 3: if a client sends relay node traffic into the proxy, bypass directly via raw TCP!
			s.handleDirectConnectTunnel(w, r, "anti-loop:relay-node")
			return
		}

		ruleMatch := s.matchTarget(r.Host)
		if ruleMatch.Matched {
			switch ruleMatch.Action {
			case RuleActionBlock:
				s.totalReq.Add(1)
				s.failedReq.Add(1)
				s.appendLog(LogEntry{
					Time:      time.Now().Format("15:04:05"),
					Mode:      "block",
					Method:    r.Method,
					TargetURL: r.Host,
					NodeName:  "拦截",
					Status:    http.StatusForbidden,
					Error:     "matched rule: " + ruleMatch.Rule.Pattern,
				})
				writeJSONError(w, http.StatusForbidden, "blocked_by_rule", "Target blocked by routing rule: "+ruleMatch.Rule.Pattern)
				return
			case RuleActionDirect:
				// Pure raw TCP passthrough — zero MITM, full native TLS/H2/WebSocket speed!
				s.handleDirectConnectTunnel(w, r, ruleMatch.Rule.Pattern)
				return
			}
		}

		s.mu.RLock()
		mitmEnabled := s.connectMITM
		ca := s.ca
		pool := s.pool
		addr := s.addr
		s.mu.RUnlock()

		if mitmEnabled && ca != nil && pool != nil {
			s.handleConnectMITM(w, r, ca, ruleMatch)
			return
		}

		s.totalReq.Add(1)
		s.failedReq.Add(1)
		s.appendLog(LogEntry{
			Time:      time.Now().Format("15:04:05"),
			Mode:      "connect",
			Method:    r.Method,
			TargetURL: r.Host,
			Status:    http.StatusNotImplemented,
			Error:     "CONNECT termination disabled; enable it in Nodes or use /__relay/proxy?url=https://...",
		})
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      false,
			"error":   "connect_not_supported",
			"message": "Stateless single-file PHP cannot hold raw TCP/TLS CONNECT tunnels. Enable experimental local HTTPS CONNECT termination (requires trusting local CA), or use gateway mode: http://" + addr + "/__relay/proxy?url=https://example.com/path",
		})
		return
	}

	// 3. Gateway query-param mode: /__relay/proxy?url=https://api.example.com/v1/items
	if r.URL.Path == "/__relay/proxy" {
		target := strings.TrimSpace(r.URL.Query().Get("url"))
		if target == "" {
			writeJSONError(w, http.StatusBadRequest, "missing_url", "Provide target via ?url=https://example.com/...")
			return
		}
		s.forwardHTTP(w, r, "gateway", target)
		return
	}

	// 4. Gateway path-prefix mode: /__relay/r/{scheme}/{host}/{path...}
	if strings.HasPrefix(r.URL.Path, "/__relay/r/") {
		target, err := parsePathPrefixTarget(r)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_gateway_path", err.Error())
			return
		}
		s.forwardHTTP(w, r, "gateway", target)
		return
	}

	// 5. Standard HTTP forward proxy mode (absolute URI, e.g. GET http://example.com/foo).
	if r.URL.IsAbs() && (r.URL.Scheme == "http" || r.URL.Scheme == "https") {
		s.forwardHTTP(w, r, "proxy", r.URL.String())
		return
	}

	// 6. Optional X-Target-URL header mode for REST clients.
	if hdrTarget := strings.TrimSpace(r.Header.Get("X-Target-URL")); hdrTarget != "" {
		s.forwardHTTP(w, r, "gateway", hdrTarget)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"service": "php-relay local gateway",
		"usage": map[string]string{
			"health":         "GET /__relay/health",
			"gateway_query":  "ANY /__relay/proxy?url=https://example.com/path",
			"gateway_prefix": "ANY /__relay/r/https/example.com/path",
			"header_mode":    "ANY / with X-Target-URL: https://example.com/path",
			"http_proxy":     "Configure HTTP proxy for plain http:// targets",
		},
	})
}

func (s *Server) currentPool() *NodePool {
	s.mu.RLock()
	p := s.pool
	s.mu.RUnlock()
	return p
}

func (s *Server) handleDirectConnectTunnel(w http.ResponseWriter, r *http.Request, matchedPattern string) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "hijack_unsupported", "Underlying connection does not support hijacking.")
		return
	}

	targetAddr := r.Host
	if _, _, err := net.SplitHostPort(targetAddr); err != nil {
		targetAddr = net.JoinHostPort(strings.Trim(targetAddr, "[]"), "443")
	}

	start := time.Now()
	s.totalReq.Add(1)
	upstreamConn, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		s.failedReq.Add(1)
		s.appendLog(LogEntry{
			Time:       time.Now().Format("15:04:05"),
			Mode:       "direct",
			Method:     http.MethodConnect,
			TargetURL:  targetAddr,
			NodeName:   "直连",
			Status:     http.StatusBadGateway,
			DurationMs: time.Since(start).Milliseconds(),
			Error:      err.Error(),
		})
		writeJSONError(w, http.StatusBadGateway, "direct_dial_failed", err.Error())
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		s.failedReq.Add(1)
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}

	go func() {
		defer clientConn.Close()
		defer upstreamConn.Close()

		var upBytes, downBytes atomic.Int64
		done := make(chan struct{}, 2)
		go func() {
			n, _ := io.Copy(upstreamConn, clientConn)
			upBytes.Add(n)
			s.bytesIn.Add(n)
			done <- struct{}{}
		}()
		go func() {
			n, _ := io.Copy(clientConn, upstreamConn)
			downBytes.Add(n)
			s.bytesOut.Add(n)
			done <- struct{}{}
		}()
		<-done
		s.appendLog(LogEntry{
			Time:       time.Now().Format("15:04:05"),
			Mode:       "direct",
			Method:     http.MethodConnect,
			TargetURL:  targetAddr + " (" + matchedPattern + ")",
			NodeName:   "直连",
			Status:     http.StatusOK,
			DurationMs: time.Since(start).Milliseconds(),
			BytesIn:    int(upBytes.Load()),
			BytesOut:   int(downBytes.Load()),
		})
	}()
}

func (s *Server) handleConnectMITM(w http.ResponseWriter, r *http.Request, ca *LocalCA, ruleMatch RuleMatch) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "hijack_unsupported", "Underlying connection does not support hijacking.")
		return
	}

	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = strings.Trim(r.Host, "[]")
		port = "443"
	}
	authority := net.JoinHostPort(host, port)
	if port == "443" {
		authority = host
		if strings.Contains(host, ":") {
			authority = "[" + host + "]"
		}
	}

	rawConn, _, err := hijacker.Hijack()
	if err != nil {
		s.totalReq.Add(1)
		s.failedReq.Add(1)
		s.appendLog(LogEntry{
			Time:      time.Now().Format("15:04:05"),
			Mode:      "https-tun",
			Method:    http.MethodConnect,
			TargetURL: r.Host,
			Status:    http.StatusBadGateway,
			Error:     "hijack failed: " + err.Error(),
		})
		return
	}
	defer rawConn.Close()

	if _, err := io.WriteString(rawConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	leafCert, err := ca.GetCertificateForHost(host)
	if err != nil {
		s.totalReq.Add(1)
		s.failedReq.Add(1)
		s.appendLog(LogEntry{
			Time:      time.Now().Format("15:04:05"),
			Mode:      "https-tun",
			Method:    http.MethodConnect,
			TargetURL: host,
			Status:    http.StatusBadGateway,
			Error:     "sign leaf cert failed: " + err.Error(),
		})
		return
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	tlsConn := tls.Server(rawConn, tlsCfg)
	defer tlsConn.Close()

	_ = tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		s.totalReq.Add(1)
		s.failedReq.Add(1)
		s.appendLog(LogEntry{
			Time:      time.Now().Format("15:04:05"),
			Mode:      "https-tun",
			Method:    http.MethodConnect,
			TargetURL: host,
			Status:    0,
			Error:     "TLS handshake failed (trust local CA?): " + err.Error(),
		})
		return
	}

	reader := bufio.NewReader(tlsConn)
	for {
		_ = tlsConn.SetDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}

		reqURI := req.URL.RequestURI()
		if reqURI == "" {
			reqURI = "/"
		}
		targetURL := "https://" + authority + reqURI
		if req.URL.IsAbs() {
			targetURL = req.URL.String()
		}

		if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
			_ = req.Body.Close()
			s.totalReq.Add(1)
			s.failedReq.Add(1)
			s.appendLog(LogEntry{
				Time:      time.Now().Format("15:04:05"),
				Mode:      "https-tun",
				Method:    req.Method,
				TargetURL: targetURL,
				Status:    http.StatusNotImplemented,
				Error:     "WebSocket upgrade is not supported on stateless PHP relay.",
			})
			writeTunnelSimpleResponse(tlsConn, http.StatusNotImplemented, "WebSocket is not supported over stateless PHP relay.")
			return
		}

		reqBody, readErr := io.ReadAll(io.LimitReader(req.Body, maxLocalRequestBytes+1))
		_ = req.Body.Close()
		if readErr != nil || len(reqBody) > maxLocalRequestBytes {
			s.totalReq.Add(1)
			s.failedReq.Add(1)
			writeTunnelSimpleResponse(tlsConn, http.StatusRequestEntityTooLarge, "Request body read error or exceeds 8 MiB limit.")
			return
		}

		fwdHeaders := make(map[string][]string)
		for name, vals := range req.Header {
			lower := strings.ToLower(name)
			if isHopByHop(lower) || lower == "host" || lower == "x-target-url" || strings.HasPrefix(lower, "x-relay-") {
				continue
			}
			cp := make([]string, len(vals))
			copy(cp, vals)
			fwdHeaders[name] = cp
		}

		pool := s.currentPool()
		if pool == nil {
			writeTunnelSimpleResponse(tlsConn, http.StatusServiceUnavailable, "Relay node pool is not ready.")
			return
		}

		timeoutSec := 30
		if p, ok := pool.ActiveProfile(); ok && p.TimeoutSec > 0 {
			timeoutSec = p.TimeoutSec + 10
		}

		start := time.Now()
		s.totalReq.Add(1)
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
		var (
			outcome *ForwardOutcome
			fwdErr  error
		)
		pinned := false
		if ruleMatch.Matched && ruleMatch.Action == RuleActionNode {
			pinned = true
			outcome, fwdErr = pool.ForwardToNode(ctx, ruleMatch.NodeID, ForwardRequest{
				Method:  req.Method,
				URL:     targetURL,
				Headers: fwdHeaders,
				Body:    reqBody,
			})
		} else {
			outcome, fwdErr = pool.Forward(ctx, ForwardRequest{
				Method:  req.Method,
				URL:     targetURL,
				Headers: fwdHeaders,
				Body:    reqBody,
			})
		}
		cancel()
		elapsed := time.Since(start).Milliseconds()

		nodeLabel := ""
		if outcome != nil {
			nodeLabel = outcome.NodeName
			if pinned && nodeLabel != "" {
				nodeLabel += " [规则]"
			}
			if outcome.WireReqBytes > 0 {
				s.bytesIn.Add(int64(outcome.WireReqBytes))
			}
			if outcome.WireResBytes > 0 {
				s.bytesOut.Add(int64(outcome.WireResBytes))
			}
			if outcome.FailedOver {
				s.failoverCount.Add(1)
			}
		}

		if fwdErr != nil || outcome == nil || outcome.Result == nil {
			s.failedReq.Add(1)
			errMsg := "forward failed"
			if fwdErr != nil {
				errMsg = fwdErr.Error()
			}
			s.appendLog(LogEntry{
				Time:       time.Now().Format("15:04:05"),
				Mode:       "https-tun",
				Method:     req.Method,
				TargetURL:  targetURL,
				NodeName:   nodeLabel,
				Status:     http.StatusBadGateway,
				DurationMs: elapsed,
				Error:      errMsg,
			})
			writeTunnelSimpleResponse(tlsConn, http.StatusBadGateway, errMsg)
			if req.Close {
				return
			}
			continue
		}

		res := outcome.Result
		s.appendLog(LogEntry{
			Time:       time.Now().Format("15:04:05"),
			Mode:       "https-tun",
			Method:     req.Method,
			TargetURL:  targetURL,
			NodeName:   nodeLabel,
			FailedOver: outcome.FailedOver,
			Status:     res.Status,
			DurationMs: elapsed,
			BytesIn:    outcome.WireReqBytes,
			BytesOut:   outcome.WireResBytes,
		})

		respHeaders := make(http.Header)
		for name, vals := range res.Headers {
			lower := strings.ToLower(name)
			// Strip alt-svc so browsers stay on HTTP/1.1 inside the proxy tunnel instead of upgrading to QUIC/UDP.
			if isHopByHop(lower) || lower == "content-length" || lower == "content-encoding" || lower == "alt-svc" {
				continue
			}
			for _, v := range vals {
				respHeaders.Add(name, v)
			}
		}

		noBody := req.Method == http.MethodHead || res.Status == http.StatusNoContent || res.Status == http.StatusNotModified || (res.Status >= 100 && res.Status < 200)
		var bodyReader io.ReadCloser = http.NoBody
		var contentLen int64 = 0
		if !noBody {
			bodyReader = io.NopCloser(bytes.NewReader(res.Body))
			contentLen = int64(len(res.Body))
		} else if res.Status == http.StatusNoContent || res.Status == http.StatusNotModified {
			contentLen = -1
		}

		outResp := &http.Response{
			StatusCode:    res.Status,
			Status:        fmt.Sprintf("%d %s", res.Status, http.StatusText(res.Status)),
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        respHeaders,
			Body:          bodyReader,
			ContentLength: contentLen,
			Close:         req.Close,
			Request:       req,
		}
		if err := outResp.Write(tlsConn); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

func writeTunnelSimpleResponse(conn net.Conn, status int, message string) {
	body := []byte(message + "\n")
	resp := &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
	}
	_ = resp.Write(conn)
}

func (s *Server) forwardHTTP(w http.ResponseWriter, r *http.Request, mode, targetURL string) {
	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_target_url", "Target URL must be a valid http:// or https:// URL.")
		return
	}

	if s.isSelfLoopHost(parsed.String()) {
		s.totalReq.Add(1)
		s.failedReq.Add(1)
		s.appendLog(LogEntry{
			Time:      time.Now().Format("15:04:05"),
			Mode:      "loop-guard",
			Method:    r.Method,
			TargetURL: parsed.String(),
			NodeName:  "防环",
			Status:    http.StatusLoopDetected,
			Error:     "blocked self-loop to local gateway",
		})
		writeJSONError(w, http.StatusLoopDetected, "loop_detected", "Self-loop to local relay gateway blocked.")
		return
	}

	ruleMatch := s.matchTarget(parsed.String())
	if s.isRelayNodeHost(parsed.String()) {
		// Anti-loop Layer 3: never forward a relay node's own URL through a relay node.
		reqBody, _ := io.ReadAll(io.LimitReader(r.Body, maxLocalRequestBytes+1))
		s.forwardDirectHTTP(w, r, parsed, reqBody)
		return
	}
	if ruleMatch.Matched && ruleMatch.Action == RuleActionBlock {
		s.totalReq.Add(1)
		s.failedReq.Add(1)
		s.appendLog(LogEntry{
			Time:      time.Now().Format("15:04:05"),
			Mode:      "block",
			Method:    r.Method,
			TargetURL: parsed.String(),
			NodeName:  "拦截",
			Status:    http.StatusForbidden,
			Error:     "matched rule: " + ruleMatch.Rule.Pattern,
		})
		writeJSONError(w, http.StatusForbidden, "blocked_by_rule", "Target blocked by routing rule: "+ruleMatch.Rule.Pattern)
		return
	}

	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxLocalRequestBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read_body_failed", err.Error())
		return
	}
	if len(reqBody) > maxLocalRequestBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large", "Request body exceeds local 8 MiB limit.")
		return
	}

	// Direct bypass rule (do not use any PHP relay node).
	if ruleMatch.Matched && ruleMatch.Action == RuleActionDirect {
		s.forwardDirectHTTP(w, r, parsed, reqBody)
		return
	}

	pool := s.currentPool()
	if pool == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "relay_not_ready", "Relay node pool is not initialized.")
		return
	}

	fwdHeaders := make(map[string][]string)
	for name, vals := range r.Header {
		lower := strings.ToLower(name)
		if isHopByHop(lower) || lower == "host" || lower == "x-target-url" || strings.HasPrefix(lower, "x-relay-") {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		fwdHeaders[name] = cp
	}

	start := time.Now()
	s.totalReq.Add(1)

	var (
		outcome *ForwardOutcome
		fwdErr  error
	)
	pinned := false
	if ruleMatch.Matched && ruleMatch.Action == RuleActionNode {
		pinned = true
		outcome, fwdErr = pool.ForwardToNode(r.Context(), ruleMatch.NodeID, ForwardRequest{
			Method:  r.Method,
			URL:     parsed.String(),
			Headers: fwdHeaders,
			Body:    reqBody,
		})
	} else {
		outcome, fwdErr = pool.Forward(r.Context(), ForwardRequest{
			Method:  r.Method,
			URL:     parsed.String(),
			Headers: fwdHeaders,
			Body:    reqBody,
		})
	}
	err = fwdErr
	elapsed := time.Since(start).Milliseconds()

	nodeLabel := ""
	if outcome != nil {
		nodeLabel = outcome.NodeName
		if pinned && nodeLabel != "" {
			nodeLabel += " [规则]"
		}
		if outcome.WireReqBytes > 0 {
			s.bytesIn.Add(int64(outcome.WireReqBytes))
		}
		if outcome.WireResBytes > 0 {
			s.bytesOut.Add(int64(outcome.WireResBytes))
		}
		if outcome.FailedOver {
			s.failoverCount.Add(1)
		}
	}

	if err != nil || outcome == nil || outcome.Result == nil {
		s.failedReq.Add(1)
		errMsg := "forward failed"
		if err != nil {
			errMsg = err.Error()
		}
		s.appendLog(LogEntry{
			Time:       time.Now().Format("15:04:05"),
			Mode:       mode,
			Method:     r.Method,
			TargetURL:  parsed.String(),
			NodeName:   nodeLabel,
			Status:     http.StatusBadGateway,
			DurationMs: elapsed,
			Error:      errMsg,
		})
		writeJSONError(w, http.StatusBadGateway, "forward_failed", errMsg)
		return
	}

	res := outcome.Result
	s.appendLog(LogEntry{
		Time:       time.Now().Format("15:04:05"),
		Mode:       mode,
		Method:     r.Method,
		TargetURL:  parsed.String(),
		NodeName:   nodeLabel,
		FailedOver: outcome.FailedOver,
		Status:     res.Status,
		DurationMs: elapsed,
		BytesIn:    outcome.WireReqBytes,
		BytesOut:   outcome.WireResBytes,
	})

	for name, vals := range res.Headers {
		lower := strings.ToLower(name)
		if isHopByHop(lower) || lower == "content-length" || lower == "content-encoding" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(name, v)
		}
	}
	w.Header().Set("X-Relay-Node", nodeLabel)
	w.Header().Set("X-Relay-Final-URL", res.FinalURL)
	w.Header().Set("X-Relay-Remote-Ms", fmt.Sprintf("%d", res.RemoteMs))
	w.WriteHeader(res.Status)
	if r.Method != http.MethodHead && len(res.Body) > 0 {
		_, _ = w.Write(res.Body)
	}
}

func (s *Server) forwardDirectHTTP(w http.ResponseWriter, r *http.Request, parsed *url.URL, reqBody []byte) {
	start := time.Now()
	s.totalReq.Add(1)
	s.bytesIn.Add(int64(len(reqBody)))

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, parsed.String(), bytes.NewReader(reqBody))
	if err != nil {
		s.failedReq.Add(1)
		writeJSONError(w, http.StatusBadRequest, "direct_req_failed", err.Error())
		return
	}
	for name, vals := range r.Header {
		lower := strings.ToLower(name)
		if isHopByHop(lower) || lower == "host" || lower == "x-target-url" || strings.HasPrefix(lower, "x-relay-") {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(name, v)
		}
	}

	res, err := s.directHTTP.Do(outReq)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		s.failedReq.Add(1)
		s.appendLog(LogEntry{
			Time:       time.Now().Format("15:04:05"),
			Mode:       "direct",
			Method:     r.Method,
			TargetURL:  parsed.String(),
			NodeName:   "直连",
			Status:     http.StatusBadGateway,
			DurationMs: elapsed,
			BytesIn:    len(reqBody),
			Error:      err.Error(),
		})
		writeJSONError(w, http.StatusBadGateway, "direct_forward_failed", err.Error())
		return
	}
	defer res.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(res.Body, 32*1024*1024))
	s.bytesOut.Add(int64(len(body)))
	s.appendLog(LogEntry{
		Time:       time.Now().Format("15:04:05"),
		Mode:       "direct",
		Method:     r.Method,
		TargetURL:  parsed.String(),
		NodeName:   "直连",
		Status:     res.StatusCode,
		DurationMs: elapsed,
		BytesIn:    len(reqBody),
		BytesOut:   len(body),
	})

	for name, vals := range res.Header {
		lower := strings.ToLower(name)
		if isHopByHop(lower) || lower == "content-length" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(name, v)
		}
	}
	w.Header().Set("X-Relay-Node", "direct")
	w.WriteHeader(res.StatusCode)
	if r.Method != http.MethodHead && len(body) > 0 {
		_, _ = w.Write(body)
	}
}

func (s *Server) appendLog(entry LogEntry) {
	entry.ID = s.seq.Add(1)
	s.mu.Lock()
	if len(s.logs) >= maxLogEntries {
		copy(s.logs, s.logs[1:])
		s.logs[len(s.logs)-1] = entry
	} else {
		s.logs = append(s.logs, entry)
	}
	cb := s.onLog
	s.mu.Unlock()
	if cb != nil {
		cb(entry)
	}
}

func parsePathPrefixTarget(r *http.Request) (string, error) {
	rest := strings.TrimPrefix(r.URL.Path, "/__relay/r/")
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 2 {
		return "", errors.New("expected format /__relay/r/{http|https}/{host}/{path}")
	}
	scheme := strings.ToLower(parts[0])
	if scheme != "http" && scheme != "https" {
		return "", errors.New("scheme must be http or https")
	}
	host := parts[1]
	if host == "" {
		return "", errors.New("missing target host")
	}
	pathPart := "/"
	if len(parts) == 3 && parts[2] != "" {
		pathPart = "/" + parts[2]
	}
	target := scheme + "://" + host + pathPart
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	return target, nil
}

func isHopByHop(lower string) bool {
	switch lower {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      false,
		"error":   code,
		"message": msg,
	})
}
