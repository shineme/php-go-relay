package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"phprelay/core/relay"
)

// TestHTTPRequest is the payload sent from the GUI Request Tester tab.
type TestHTTPRequest struct {
	Method      string `json:"method"`
	URL         string `json:"url"`
	HeadersJSON string `json:"headers_json"`
	Body        string `json:"body"`
}

// TestHTTPResponse is returned to the GUI Request Tester tab.
type TestHTTPResponse struct {
	Ok           bool                `json:"ok"`
	Status       int                 `json:"status"`
	FinalURL     string              `json:"final_url"`
	Redirects    int                 `json:"redirects"`
	RemoteMs     int64               `json:"remote_ms"`
	TotalMs      int64               `json:"total_ms"`
	WireReqBytes int                 `json:"wire_req_bytes"`
	WireResBytes int                 `json:"wire_res_bytes"`
	Headers      map[string][]string `json:"headers"`
	Body         string              `json:"body"`
	IsBinary     bool                `json:"is_binary"`
	Error        string              `json:"error,omitempty"`
}

// App binds the Go relay core to the Wails v2 frontend.
type App struct {
	mu      sync.Mutex
	ctx     context.Context
	cfgPath string
	caDir   string
	cfg     relay.AppConfig
	server  *relay.Server
}

// NewApp constructs the App controller and loads persisted config.
func NewApp() *App {
	cfgPath, err := relay.DefaultConfigPath()
	if err != nil {
		cfgPath = "config.json"
	}
	caDir, err := relay.DefaultCADir()
	if err != nil {
		caDir = "ca"
	}
	cfg, err := relay.LoadConfig(cfgPath)
	if err != nil {
		cfg = relay.DefaultConfig()
	}

	app := &App{
		cfgPath: cfgPath,
		caDir:   caDir,
		cfg:     cfg,
	}
	app.server = relay.NewServer(func(entry relay.LogEntry) {
		app.mu.Lock()
		ctx := app.ctx
		app.mu.Unlock()
		if ctx != nil {
			runtime.EventsEmit(ctx, "relay:log", entry)
		}
	})
	app.server.SetStatsCallback(func(st relay.ServerStatus) {
		app.mu.Lock()
		ctx := app.ctx
		app.mu.Unlock()
		if ctx != nil {
			runtime.EventsEmit(ctx, "relay:stats", st)
		}
	})
	return app
}

func (a *App) rebuildAndApplyPoolLocked() error {
	pool, err := relay.NewNodePool(a.cfg.Profiles, a.cfg.ActiveProfileID, a.cfg.RoutingMode)
	if err != nil {
		return err
	}
	a.server.UpdatePool(pool)
	return nil
}

func (a *App) startup(ctx context.Context) {
	a.mu.Lock()
	a.ctx = ctx
	a.mu.Unlock()
}

func (a *App) shutdown(ctx context.Context) {
	// Safety Layer 4: always restore original Windows system proxy on exit!
	_ = relay.DisableSystemProxy()
	stopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = a.server.Stop(stopCtx)
}

func (a *App) syncGlobalBypassLocked() {
	if !relay.SystemProxyEnabled() {
		return
	}
	st := a.server.Status()
	addr := st.ListenAddr
	if addr == "" {
		addr = a.cfg.ListenAddr
	}
	_, _ = relay.EnableSystemProxy(addr, a.cfg.Profiles, a.cfg.RoutingRules)
}

// GlobalTunnelStatus reports whether OS global HTTP/HTTPS proxy takeover is active.
type GlobalTunnelStatus struct {
	Enabled bool   `json:"enabled"`
	Bypass  string `json:"bypass"`
	Addr    string `json:"addr"`
}

// GetGlobalTunnelStatus returns the live global tunnel state and anti-loop bypass list.
func (a *App) GetGlobalTunnelStatus() GlobalTunnelStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	addr := a.cfg.ListenAddr
	if st := a.server.Status(); st.Running && st.ListenAddr != "" {
		addr = st.ListenAddr
	}
	return GlobalTunnelStatus{
		Enabled: relay.SystemProxyEnabled(),
		Bypass:  relay.BuildProxyBypass(a.cfg.Profiles, a.cfg.RoutingRules),
		Addr:    addr,
	}
}

// SetGlobalTunnel safely toggles Windows global system proxy with 4-layer anti-loop protection.
// Auto-starts the local gateway before activating the OS proxy, and restores original OS settings when turned off.
func (a *App) SetGlobalTunnel(enabled bool) (GlobalTunnelStatus, error) {
	if !enabled {
		if err := relay.DisableSystemProxy(); err != nil {
			return a.GetGlobalTunnelStatus(), err
		}
		return a.GetGlobalTunnelStatus(), nil
	}

	// Ensure local gateway is running BEFORE redirecting OS traffic to it (prevents chicken-and-egg deadlock).
	if !a.server.Status().Running {
		if _, err := a.StartServer(); err != nil {
			return a.GetGlobalTunnelStatus(), fmt.Errorf("无法先启动本地网关，已中止开启全局代理: %w", err)
		}
	}

	a.mu.Lock()
	addr := a.server.Status().ListenAddr
	if addr == "" {
		addr = a.cfg.ListenAddr
	}
	profiles := append([]relay.Profile(nil), a.cfg.Profiles...)
	rules := append([]relay.RoutingRule(nil), a.cfg.RoutingRules...)
	a.mu.Unlock()

	bypass, err := relay.EnableSystemProxy(addr, profiles, rules)
	if err != nil {
		return a.GetGlobalTunnelStatus(), err
	}
	return GlobalTunnelStatus{
		Enabled: true,
		Bypass:  bypass,
		Addr:    addr,
	}, nil
}

// GetConfigPath returns the absolute path where config.json is saved.
func (a *App) GetConfigPath() string {
	return a.cfgPath
}

// GetConfig returns the current saved application configuration.
func (a *App) GetConfig() relay.AppConfig {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg
}

// SaveProfile creates or updates a node profile and persists config.json.
func (a *App) SaveProfile(p relay.Profile) (relay.AppConfig, error) {
	if err := p.Validate(); err != nil {
		return relay.AppConfig{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	updated := false
	for i := range a.cfg.Profiles {
		if a.cfg.Profiles[i].ID == p.ID {
			a.cfg.Profiles[i] = p
			updated = true
			break
		}
	}
	if !updated {
		a.cfg.Profiles = append(a.cfg.Profiles, p)
	}
	if a.cfg.ActiveProfileID == "" {
		a.cfg.ActiveProfileID = p.ID
	}
	if err := relay.SaveConfig(a.cfgPath, a.cfg); err != nil {
		return relay.AppConfig{}, err
	}
	_ = a.rebuildAndApplyPoolLocked()
	a.syncGlobalBypassLocked()
	return a.cfg, nil
}

// DeleteProfile removes a profile by ID (keeps at least one profile).
func (a *App) DeleteProfile(id string) (relay.AppConfig, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.cfg.Profiles) <= 1 {
		return relay.AppConfig{}, errors.New("至少保留一个节点配置")
	}
	next := make([]relay.Profile, 0, len(a.cfg.Profiles)-1)
	for _, p := range a.cfg.Profiles {
		if p.ID != id {
			next = append(next, p)
		}
	}
	a.cfg.Profiles = next
	if a.cfg.ActiveProfileID == id {
		a.cfg.ActiveProfileID = next[0].ID
	}
	if err := relay.SaveConfig(a.cfgPath, a.cfg); err != nil {
		return relay.AppConfig{}, err
	}
	_ = a.rebuildAndApplyPoolLocked()
	a.syncGlobalBypassLocked()
	return a.cfg, nil
}

// SetActiveProfile selects the active profile used by the local gateway and tester.
func (a *App) SetActiveProfile(id string) (relay.AppConfig, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	found := false
	for _, p := range a.cfg.Profiles {
		if p.ID == id {
			found = true
			break
		}
	}
	if !found {
		return relay.AppConfig{}, errors.New("未找到指定的节点配置")
	}
	a.cfg.ActiveProfileID = id
	if err := relay.SaveConfig(a.cfgPath, a.cfg); err != nil {
		return relay.AppConfig{}, err
	}
	_ = a.rebuildAndApplyPoolLocked()
	return a.cfg, nil
}

// SetRoutingMode switches between single | round_robin | failover live.
func (a *App) SetRoutingMode(mode string) (relay.AppConfig, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.RoutingMode = relay.NormalizeRoutingMode(mode)
	if err := relay.SaveConfig(a.cfgPath, a.cfg); err != nil {
		return relay.AppConfig{}, err
	}
	_ = a.rebuildAndApplyPoolLocked()
	return a.cfg, nil
}

// SetProfileDisabled enables or disables a node inside multi-node routing.
func (a *App) SetProfileDisabled(id string, disabled bool) (relay.AppConfig, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	updated := false
	enabledCount := 0
	for i := range a.cfg.Profiles {
		if a.cfg.Profiles[i].ID == id {
			a.cfg.Profiles[i].Disabled = disabled
			updated = true
		}
		if !a.cfg.Profiles[i].Disabled {
			enabledCount++
		}
	}
	if !updated {
		return relay.AppConfig{}, errors.New("未找到指定的节点配置")
	}
	if enabledCount == 0 {
		for i := range a.cfg.Profiles {
			if a.cfg.Profiles[i].ID == id {
				a.cfg.Profiles[i].Disabled = false
			}
		}
		return relay.AppConfig{}, errors.New("至少需要保留一个已启用的节点")
	}
	if err := relay.SaveConfig(a.cfgPath, a.cfg); err != nil {
		return relay.AppConfig{}, err
	}
	_ = a.rebuildAndApplyPoolLocked()
	return a.cfg, nil
}

// SaveRoutingRules validates, persists, and hot-reloads domain routing rules live.
func (a *App) SaveRoutingRules(rules []relay.RoutingRule) (relay.AppConfig, error) {
	clean := make([]relay.RoutingRule, 0, len(rules))
	for _, r := range rules {
		if err := r.Validate(); err != nil {
			return relay.AppConfig{}, err
		}
		clean = append(clean, r)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.RoutingRules = clean
	if err := relay.SaveConfig(a.cfgPath, a.cfg); err != nil {
		return relay.AppConfig{}, err
	}
	a.server.UpdateRules(clean)
	a.syncGlobalBypassLocked()
	return a.cfg, nil
}

// TestRoutingRule evaluates which rule matches a URL or hostname without sending traffic.
func (a *App) TestRoutingRule(target string) relay.RuleMatch {
	a.mu.Lock()
	rules := append([]relay.RoutingRule(nil), a.cfg.RoutingRules...)
	a.mu.Unlock()
	return relay.MatchRule(rules, target)
}

// SetListenAddr updates the local listener address (e.g. 127.0.0.1:18080).
func (a *App) SetListenAddr(addr string) (relay.AppConfig, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return relay.AppConfig{}, errors.New("监听地址不能为空")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.ListenAddr = addr
	if err := relay.SaveConfig(a.cfgPath, a.cfg); err != nil {
		return relay.AppConfig{}, err
	}
	return a.cfg, nil
}

// SetConnectMITM toggles experimental local HTTPS CONNECT termination live.
func (a *App) SetConnectMITM(enabled bool) (relay.AppConfig, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var ca *relay.LocalCA
	if enabled {
		var err error
		ca, err = relay.LoadOrCreateCA(a.caDir)
		if err != nil {
			return relay.AppConfig{}, fmt.Errorf("生成本地 CA 失败: %w", err)
		}
	}
	if err := a.server.SetConnectMITM(enabled, ca); err != nil {
		return relay.AppConfig{}, err
	}
	a.cfg.EnableConnectMITM = enabled
	if err := relay.SaveConfig(a.cfgPath, a.cfg); err != nil {
		return relay.AppConfig{}, err
	}
	return a.cfg, nil
}

// GetCAInfo returns metadata for the local CA certificate (never exposes ca.key content).
func (a *App) GetCAInfo() relay.CAInfo {
	a.mu.Lock()
	dir := a.caDir
	a.mu.Unlock()
	return relay.InspectCA(dir)
}

// EnsureCA creates the local CA if missing and returns its metadata.
func (a *App) EnsureCA() (relay.CAInfo, error) {
	a.mu.Lock()
	dir := a.caDir
	a.mu.Unlock()
	ca, err := relay.LoadOrCreateCA(dir)
	if err != nil {
		return relay.CAInfo{}, err
	}
	return ca.Info(), nil
}

// RegenerateCA generates a brand-new local CA keypair and hot-swaps it on the running server.
func (a *App) RegenerateCA() (relay.CAInfo, error) {
	a.mu.Lock()
	dir := a.caDir
	mitm := a.cfg.EnableConnectMITM
	a.mu.Unlock()
	ca, err := relay.CreateCA(dir)
	if err != nil {
		return relay.CAInfo{}, err
	}
	_ = a.server.SetConnectMITM(mitm, ca)
	return ca.Info(), nil
}

// GenerateSecret returns a cryptographically random 64-character hex secret.
func (a *App) GenerateSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// StartServer starts the local HTTP gateway using all configured nodes and routing strategy.
func (a *App) StartServer() (relay.ServerStatus, error) {
	a.mu.Lock()
	addr := a.cfg.ListenAddr
	mitm := a.cfg.EnableConnectMITM
	caDir := a.caDir
	profiles := append([]relay.Profile(nil), a.cfg.Profiles...)
	activeID := a.cfg.ActiveProfileID
	routingMode := a.cfg.RoutingMode
	rules := append([]relay.RoutingRule(nil), a.cfg.RoutingRules...)
	profile, ok := a.cfg.ActiveProfile()
	a.mu.Unlock()
	if !ok {
		return a.server.Status(), errors.New("没有可用的节点配置")
	}

	pool, err := relay.NewNodePool(profiles, activeID, routingMode)
	if err != nil {
		return a.server.Status(), err
	}

	opts := relay.ServerOptions{
		Pool:  pool,
		Rules: rules,
	}
	if mitm {
		ca, err := relay.LoadOrCreateCA(caDir)
		if err != nil {
			return a.server.Status(), fmt.Errorf("加载本地 CA 失败: %w", err)
		}
		opts.EnableConnectMITM = true
		opts.CA = ca
	}
	if err := a.server.StartWithOptions(addr, profile, opts); err != nil {
		return a.server.Status(), err
	}
	return a.server.Status(), nil
}

// StopServer stops the local HTTP gateway gracefully (and restores OS system proxy if active).
func (a *App) StopServer() (relay.ServerStatus, error) {
	_ = relay.DisableSystemProxy()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := a.server.Stop(ctx); err != nil {
		return a.server.Status(), err
	}
	return a.server.Status(), nil
}

// GetStatus returns live metrics and listener status.
func (a *App) GetStatus() relay.ServerStatus {
	return a.server.Status()
}

// GetLogs returns recent forwarded request logs.
func (a *App) GetLogs() []relay.LogEntry {
	return a.server.Logs()
}

// ClearLogs clears the in-memory log buffer.
func (a *App) ClearLogs() {
	a.server.ClearLogs()
}

// PingActive runs a signed health check against the active PHP relay node.
func (a *App) PingActive() relay.PingResult {
	a.mu.Lock()
	profile, ok := a.cfg.ActiveProfile()
	a.mu.Unlock()
	if !ok {
		return relay.PingResult{Ok: false, Error: "没有可用的节点配置"}
	}
	return a.PingProfile(profile)
}

// PingProfile runs a signed health check against the supplied profile.
func (a *App) PingProfile(p relay.Profile) relay.PingResult {
	client, err := relay.NewClient(p)
	if err != nil {
		return relay.PingResult{Ok: false, Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(p.TimeoutSec+5)*time.Second)
	defer cancel()
	return client.Ping(ctx)
}

// TestRequest forwards an arbitrary HTTP/HTTPS request through the active PHP relay node.
func (a *App) TestRequest(req TestHTTPRequest) TestHTTPResponse {
	a.mu.Lock()
	profile, ok := a.cfg.ActiveProfile()
	a.mu.Unlock()
	if !ok {
		return TestHTTPResponse{Ok: false, Error: "没有可用的节点配置"}
	}

	client, err := relay.NewClient(profile)
	if err != nil {
		return TestHTTPResponse{Ok: false, Error: err.Error()}
	}

	headers := make(map[string][]string)
	if trimmed := strings.TrimSpace(req.HeadersJSON); trimmed != "" {
		var raw map[string]string
		if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
			return TestHTTPResponse{Ok: false, Error: "Headers JSON 解析失败: " + err.Error()}
		}
		for k, v := range raw {
			if strings.TrimSpace(k) != "" {
				headers[k] = []string{v}
			}
		}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(profile.TimeoutSec+5)*time.Second)
	defer cancel()

	res, err := client.Forward(ctx, relay.ForwardRequest{
		Method:  method,
		URL:     strings.TrimSpace(req.URL),
		Headers: headers,
		Body:    []byte(req.Body),
	})
	if err != nil {
		return TestHTTPResponse{Ok: false, Error: err.Error()}
	}

	isBinary := !utf8.Valid(res.Body)
	bodyText := string(res.Body)
	if isBinary {
		bodyText = fmt.Sprintf("[Binary payload: %d bytes]", len(res.Body))
	}

	return TestHTTPResponse{
		Ok:           true,
		Status:       res.Status,
		FinalURL:     res.FinalURL,
		Redirects:    res.Redirects,
		RemoteMs:     res.RemoteMs,
		TotalMs:      res.TotalMs,
		WireReqBytes: res.WireReqBytes,
		WireResBytes: res.WireResBytes,
		Headers:      res.Headers,
		Body:         bodyText,
		IsBinary:     isBinary,
	}
}
