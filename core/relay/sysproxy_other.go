//go:build !windows

package relay

import (
	"errors"
	"strings"
)

func EnableSystemProxy(listenAddr string, profiles []Profile, rules []RoutingRule) (string, error) {
	return "", errors.New("global system proxy toggle is currently implemented for Windows only")
}

func DisableSystemProxy() error {
	return nil
}

func SystemProxyEnabled() bool {
	return false
}

func BuildProxyBypass(profiles []Profile, rules []RoutingRule) string {
	var items []string
	items = append(items, "localhost", "127.*")
	for _, p := range profiles {
		if h := ExtractHost(p.Endpoint); h != "" {
			items = append(items, h)
		}
	}
	return strings.Join(items, ";")
}
