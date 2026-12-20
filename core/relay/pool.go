package relay

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
)

// NodeMetrics holds live health and traffic telemetry for a single node in a pool.
type NodeMetrics struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Endpoint         string `json:"endpoint"`
	Active           bool   `json:"active"`
	Disabled         bool   `json:"disabled"`
	Requests         int64  `json:"requests"`
	Failures         int64  `json:"failures"`
	BytesIn          int64  `json:"bytes_in"`
	BytesOut         int64  `json:"bytes_out"`
	LastLatencyMs    int64  `json:"last_latency_ms"`
	LastError        string `json:"last_error,omitempty"`
	Health           string `json:"health"` // unknown | healthy | degraded | down
	ConsecutiveFails int    `json:"consecutive_fails"`
}

type poolEntry struct {
	profile  Profile
	client   *Client
	active   bool
	disabled bool

	mu               sync.Mutex
	requests         int64
	failures         int64
	bytesIn          int64
	bytesOut         int64
	lastLatencyMs    int64
	lastError        string
	consecutiveFails int
}

// NodePool coordinates single, round-robin, and automatic failover routing across PHP nodes.
type NodePool struct {
	mu      sync.RWMutex
	mode    string
	entries []*poolEntry
	rr      atomic.Uint64
}

// NewSingleNodePool wraps a single Profile as a one-node pool.
func NewSingleNodePool(profile Profile) (*NodePool, error) {
	return NewNodePool([]Profile{profile}, profile.ID, RoutingSingle)
}

// NewNodePool validates profiles and initializes a routing pool.
// Disabled profiles are kept for display in Stats() but excluded from traffic forwarding.
func NewNodePool(profiles []Profile, activeID, mode string) (*NodePool, error) {
	mode = NormalizeRoutingMode(mode)
	entries := make([]*poolEntry, 0, len(profiles))
	enabledCount := 0
	for _, p := range profiles {
		entry := &poolEntry{
			profile:  p,
			active:   p.ID == activeID,
			disabled: p.Disabled,
		}
		if !p.Disabled {
			c, err := NewClient(p)
			if err != nil {
				// Skip invalid nodes in multi-node modes only if others exist; collect via nil client.
				entry.lastError = err.Error()
				entry.disabled = true
			} else {
				entry.client = c
				enabledCount++
			}
		}
		entries = append(entries, entry)
	}
	if enabledCount == 0 {
		return nil, errors.New("没有可用的有效节点（请检查地址、密钥与启用状态）")
	}
	return &NodePool{
		mode:    mode,
		entries: entries,
	}, nil
}

// Mode returns the current routing strategy (single | round_robin | failover).
func (p *NodePool) Mode() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.mode
}

// SetMode changes routing mode live without dropping stats.
func (p *NodePool) SetMode(mode string) {
	p.mu.Lock()
	p.mode = NormalizeRoutingMode(mode)
	p.mu.Unlock()
}

// ActiveEntry returns the preferred active node (or first enabled node).
func (p *NodePool) ActiveProfile() (Profile, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, e := range p.entries {
		if e.active && e.client != nil {
			return e.profile, true
		}
	}
	for _, e := range p.entries {
		if e.client != nil {
			return e.profile, true
		}
	}
	return Profile{}, false
}

// Stats returns a snapshot of metrics for every node in the pool.
func (p *NodePool) Stats() []NodeMetrics {
	p.mu.RLock()
	entries := make([]*poolEntry, len(p.entries))
	copy(entries, p.entries)
	p.mu.RUnlock()

	out := make([]NodeMetrics, 0, len(entries))
	for _, e := range entries {
		e.mu.Lock()
		health := "unknown"
		if e.requests > 0 {
			switch {
			case e.consecutiveFails >= 3:
				health = "down"
			case e.consecutiveFails > 0:
				health = "degraded"
			default:
				health = "healthy"
			}
		}
		m := NodeMetrics{
			ID:               e.profile.ID,
			Name:             e.profile.Name,
			Endpoint:         e.profile.Endpoint,
			Active:           e.active,
			Disabled:         e.disabled,
			Requests:         e.requests,
			Failures:         e.failures,
			BytesIn:          e.bytesIn,
			BytesOut:         e.bytesOut,
			LastLatencyMs:    e.lastLatencyMs,
			LastError:        e.lastError,
			Health:           health,
			ConsecutiveFails: e.consecutiveFails,
		}
		e.mu.Unlock()
		out = append(out, m)
	}
	return out
}

// ForwardOutcome reports the result and routing trace of a pooled forward attempt.
type ForwardOutcome struct {
	Result       *ForwardResult
	NodeID       string
	NodeName     string
	NodeEndpoint string
	FailedOver   bool
	Attempts     int
	WireReqBytes int
	WireResBytes int
}

// orderedEntries returns enabled clients ordered by routing strategy.
func (p *NodePool) orderedEntries() []*poolEntry {
	p.mu.RLock()
	mode := p.mode
	enabled := make([]*poolEntry, 0, len(p.entries))
	var activeEntry *poolEntry
	for _, e := range p.entries {
		if e.client == nil || e.disabled {
			continue
		}
		if e.active {
			activeEntry = e
		}
		enabled = append(enabled, e)
	}
	p.mu.RUnlock()

	if len(enabled) == 0 {
		return nil
	}

	switch mode {
	case RoutingRoundRobin:
		start := int((p.rr.Add(1) - 1) % uint64(len(enabled)))
		rotated := make([]*poolEntry, 0, len(enabled))
		for i := 0; i < len(enabled); i++ {
			rotated = append(rotated, enabled[(start+i)%len(enabled)])
		}
		return rotated
	case RoutingFailover:
		if activeEntry == nil {
			return enabled
		}
		ordered := make([]*poolEntry, 0, len(enabled))
		ordered = append(ordered, activeEntry)
		for _, e := range enabled {
			if e != activeEntry {
				ordered = append(ordered, e)
			}
		}
		return ordered
	default: // RoutingSingle
		if activeEntry != nil {
			return []*poolEntry{activeEntry}
		}
		return enabled[:1]
	}
}

// ForwardToNode forces a request through a specific node ID (used by pinned routing rules).
func (p *NodePool) ForwardToNode(ctx context.Context, nodeID string, req ForwardRequest) (*ForwardOutcome, error) {
	p.mu.RLock()
	var target *poolEntry
	for _, e := range p.entries {
		if e.profile.ID == nodeID {
			target = e
			break
		}
	}
	p.mu.RUnlock()

	if target == nil {
		return nil, fmt.Errorf("规则指定的节点 (%s) 不存在", nodeID)
	}
	if target.disabled || target.client == nil {
		return nil, fmt.Errorf("规则指定的节点「%s」已停用或配置无效", target.profile.Name)
	}

	res, err := target.client.Forward(ctx, req)
	if err != nil {
		target.mu.Lock()
		target.requests++
		target.failures++
		target.consecutiveFails++
		target.lastError = err.Error()
		target.mu.Unlock()
		return nil, fmt.Errorf("%s: %w", target.profile.Name, err)
	}

	target.mu.Lock()
	target.requests++
	target.consecutiveFails = 0
	target.bytesIn += int64(res.WireReqBytes)
	target.bytesOut += int64(res.WireResBytes)
	target.lastLatencyMs = res.TotalMs
	target.lastError = ""
	target.mu.Unlock()

	return &ForwardOutcome{
		Result:       res,
		NodeID:       target.profile.ID,
		NodeName:     target.profile.Name,
		NodeEndpoint: target.profile.Endpoint,
		FailedOver:   false,
		Attempts:     1,
		WireReqBytes: res.WireReqBytes,
		WireResBytes: res.WireResBytes,
	}, nil
}

// Forward routes a request according to the pool strategy and fails over automatically when allowed.
func (p *NodePool) Forward(ctx context.Context, req ForwardRequest) (*ForwardOutcome, error) {
	candidates := p.orderedEntries()
	if len(candidates) == 0 {
		return nil, errors.New("没有可用的在线节点")
	}

	var errs []string
	totalWireIn := 0
	totalWireOut := 0

	for idx, entry := range candidates {
		res, err := entry.client.Forward(ctx, req)
		if err != nil {
			entry.mu.Lock()
			entry.requests++
			entry.failures++
			entry.consecutiveFails++
			entry.lastError = err.Error()
			entry.mu.Unlock()
			errs = append(errs, fmt.Sprintf("%s: %s", entry.profile.Name, err.Error()))
			continue
		}

		totalWireIn += res.WireReqBytes
		totalWireOut += res.WireResBytes

		entry.mu.Lock()
		entry.requests++
		entry.consecutiveFails = 0
		entry.bytesIn += int64(res.WireReqBytes)
		entry.bytesOut += int64(res.WireResBytes)
		entry.lastLatencyMs = res.TotalMs
		entry.lastError = ""
		entry.mu.Unlock()

		return &ForwardOutcome{
			Result:       res,
			NodeID:       entry.profile.ID,
			NodeName:     entry.profile.Name,
			NodeEndpoint: entry.profile.Endpoint,
			FailedOver:   idx > 0,
			Attempts:     idx + 1,
			WireReqBytes: totalWireIn,
			WireResBytes: totalWireOut,
		}, nil
	}

	return &ForwardOutcome{
		Attempts:     len(candidates),
		WireReqBytes: totalWireIn,
		WireResBytes: totalWireOut,
	}, fmt.Errorf("所有节点转发失败 (%s)", strings.Join(errs, " | "))
}
