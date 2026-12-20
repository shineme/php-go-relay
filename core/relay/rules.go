package relay

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"strings"
)

const (
	RuleActionDirect = "direct"
	RuleActionNode   = "node"
	RuleActionBlock  = "block"
)

// RoutingRule routes matching hosts directly, to a specific node ID, or blocks them.
type RoutingRule struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Action  string `json:"action"`            // direct | node | block
	NodeID  string `json:"node_id,omitempty"` // required when Action == "node"
	Enabled bool   `json:"enabled"`
	Note    string `json:"note,omitempty"`
}

// RuleMatch describes which rule matched a target host/URL.
type RuleMatch struct {
	Matched bool        `json:"matched"`
	Rule    RoutingRule `json:"rule,omitempty"`
	Host    string      `json:"host"`
	Action  string      `json:"action"` // direct | node | block | default
	NodeID  string      `json:"node_id,omitempty"`
}

// Validate normalizes and verifies a RoutingRule.
func (r *RoutingRule) Validate() error {
	r.Pattern = strings.TrimSpace(strings.ToLower(r.Pattern))
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	r.NodeID = strings.TrimSpace(r.NodeID)
	r.Note = strings.TrimSpace(r.Note)

	if r.Pattern == "" {
		return errors.New("规则匹配模式不能为空")
	}
	switch r.Action {
	case RuleActionDirect, RuleActionBlock:
		r.NodeID = ""
	case RuleActionNode:
		if r.NodeID == "" {
			return errors.New("选择「指定节点」时必须选择一个目标节点")
		}
	default:
		return errors.New("不支持的规则动作，仅支持 direct / node / block")
	}
	if r.ID == "" {
		b := make([]byte, 4)
		_, _ = rand.Read(b)
		r.ID = "rule-" + hex.EncodeToString(b)
	}
	return nil
}

// ExtractHost extracts a lowercase hostname/IP (without port or brackets) from a URL or host:port.
func ExtractHost(target string) string {
	s := strings.TrimSpace(target)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	} else if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return strings.ToLower(strings.Trim(strings.TrimSpace(s), "[]"))
}

// MatchRule evaluates rules top-to-bottom and returns the first matching enabled rule.
func MatchRule(rules []RoutingRule, target string) RuleMatch {
	host := ExtractHost(target)
	if host == "" {
		return RuleMatch{Matched: false, Host: "", Action: "default"}
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if matchPattern(r.Pattern, host) {
			return RuleMatch{
				Matched: true,
				Rule:    r,
				Host:    host,
				Action:  strings.ToLower(r.Action),
				NodeID:  r.NodeID,
			}
		}
	}
	return RuleMatch{Matched: false, Host: host, Action: "default"}
}

func matchPattern(pattern, host string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if p == "" || h == "" {
		return false
	}
	// Strip optional scheme/path from user-entered pattern (preserve CIDR like 192.168.0.0/16).
	if strings.Contains(p, "://") {
		p = ExtractHost(p)
	}

	// CIDR match (e.g. 192.168.0.0/16, 10.0.0.0/8).
	if strings.Contains(p, "/") {
		if _, cidr, err := net.ParseCIDR(p); err == nil {
			if ip := net.ParseIP(h); ip != nil {
				return cidr.Contains(ip)
			}
		}
		return false
	}

	// Exact match.
	if p == h {
		return true
	}

	// Wildcard subdomain: "*.example.com" matches both "www.example.com" and "example.com".
	if strings.HasPrefix(p, "*.") {
		base := p[2:]
		if base == "" {
			return false
		}
		return h == base || strings.HasSuffix(h, "."+base)
	}

	// Dot suffix: ".example.com".
	if strings.HasPrefix(p, ".") {
		base := p[1:]
		return h == base || strings.HasSuffix(h, "."+base)
	}

	// Simple glob wildcard (e.g. "192.168.*", "*google*", "api.*.example.com").
	if strings.Contains(p, "*") {
		return simpleWildcardMatch(p, h)
	}

	return false
}

func simpleWildcardMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	pos := len(parts[0])
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			continue
		}
		idx := strings.Index(s[pos:], parts[i])
		if idx < 0 {
			return false
		}
		pos += idx + len(parts[i])
	}
	suffix := parts[len(parts)-1]
	return strings.HasSuffix(s[pos:], suffix)
}
