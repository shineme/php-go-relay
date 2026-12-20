//go:build windows

package relay

import (
	"fmt"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	internetSettingsKey           = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37

	hkeyCurrentUser = uintptr(0x80000001)
	keyQueryValue   = 0x0001
	keySetValue     = 0x0002
	regSZ           = 1
	regDWord        = 4
)

var (
	modAdvapi32           = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW     = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegCloseKey       = modAdvapi32.NewProc("RegCloseKey")
	procRegQueryValueExW  = modAdvapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW    = modAdvapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW   = modAdvapi32.NewProc("RegDeleteValueW")
	modWininet            = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOption = modWininet.NewProc("InternetSetOptionW")
)

type savedWinProxy struct {
	valid         bool
	proxyEnable   uint32
	proxyServer   string
	proxyOverride string
	hasServer     bool
	hasOverride   bool
}

var sysProxyState struct {
	mu      sync.Mutex
	enabled bool
	saved   savedWinProxy
}

// EnableSystemProxy activates Windows per-user HTTP/HTTPS proxy with anti-loop bypass entries.
// Saves original registry values so DisableSystemProxy can restore them cleanly.
func EnableSystemProxy(listenAddr string, profiles []Profile, rules []RoutingRule) (string, error) {
	sysProxyState.mu.Lock()
	defer sysProxyState.mu.Unlock()

	hKey, err := openInternetSettingsKey()
	if err != nil {
		return "", err
	}
	defer regClose(hKey)

	if !sysProxyState.enabled {
		snap := savedWinProxy{valid: true}
		if v, ok := regGetDWord(hKey, "ProxyEnable"); ok {
			snap.proxyEnable = v
		}
		if v, ok := regGetString(hKey, "ProxyServer"); ok {
			snap.proxyServer = v
			snap.hasServer = true
		}
		if v, ok := regGetString(hKey, "ProxyOverride"); ok {
			snap.proxyOverride = v
			snap.hasOverride = true
		}
		sysProxyState.saved = snap
	}

	bypass := BuildProxyBypass(profiles, rules)
	if err := regSetString(hKey, "ProxyServer", listenAddr); err != nil {
		return "", fmt.Errorf("设置 ProxyServer 失败: %w", err)
	}
	if err := regSetString(hKey, "ProxyOverride", bypass); err != nil {
		return "", fmt.Errorf("设置 ProxyOverride 失败: %w", err)
	}
	if err := regSetDWord(hKey, "ProxyEnable", 1); err != nil {
		return "", fmt.Errorf("启用 ProxyEnable 失败: %w", err)
	}

	notifyWinInetProxyChange()
	sysProxyState.enabled = true
	return bypass, nil
}

// DisableSystemProxy restores the exact Windows proxy configuration saved before enabling.
func DisableSystemProxy() error {
	sysProxyState.mu.Lock()
	defer sysProxyState.mu.Unlock()

	if !sysProxyState.enabled {
		return nil
	}

	hKey, err := openInternetSettingsKey()
	if err != nil {
		return err
	}
	defer regClose(hKey)

	snap := sysProxyState.saved
	if snap.valid {
		_ = regSetDWord(hKey, "ProxyEnable", snap.proxyEnable)
		if snap.hasServer {
			_ = regSetString(hKey, "ProxyServer", snap.proxyServer)
		} else {
			_ = regDeleteValue(hKey, "ProxyServer")
		}
		if snap.hasOverride {
			_ = regSetString(hKey, "ProxyOverride", snap.proxyOverride)
		} else {
			_ = regDeleteValue(hKey, "ProxyOverride")
		}
	} else {
		_ = regSetDWord(hKey, "ProxyEnable", 0)
	}

	notifyWinInetProxyChange()
	sysProxyState.enabled = false
	sysProxyState.saved = savedWinProxy{}
	return nil
}

// SystemProxyEnabled reports whether this process currently owns the global Windows proxy.
func SystemProxyEnabled() bool {
	sysProxyState.mu.Lock()
	defer sysProxyState.mu.Unlock()
	return sysProxyState.enabled
}

// BuildProxyBypass returns a Windows semicolon-separated bypass list ensuring:
// 1. localhost / loopback / private LANs never loop through the local proxy
// 2. all configured relay.php node hosts bypass the proxy (critical anti-loop!)
// 3. compatible direct routing rule domains bypass the proxy directly at OS level
func BuildProxyBypass(profiles []Profile, rules []RoutingRule) string {
	seen := make(map[string]struct{})
	var items []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		items = append(items, s)
	}

	for _, base := range []string{
		"localhost",
		"127.*",
		"10.*",
		"172.16.*",
		"172.17.*",
		"172.18.*",
		"172.19.*",
		"172.20.*",
		"172.21.*",
		"172.22.*",
		"172.23.*",
		"172.24.*",
		"172.25.*",
		"172.26.*",
		"172.27.*",
		"172.28.*",
		"172.29.*",
		"172.30.*",
		"172.31.*",
		"192.168.*",
		"[::1]",
		"<local>",
	} {
		add(base)
	}

	// Critical anti-loop: always bypass every configured relay.php endpoint host.
	for _, p := range profiles {
		if h := ExtractHost(p.Endpoint); h != "" {
			add(h)
		}
	}

	// Push compatible direct routing rules down to Windows ProxyOverride.
	for _, r := range rules {
		if !r.Enabled || strings.ToLower(r.Action) != RuleActionDirect {
			continue
		}
		pat := strings.TrimSpace(strings.ToLower(r.Pattern))
		if pat == "" || strings.Contains(pat, "/") {
			continue
		}
		if strings.HasPrefix(pat, ".") {
			add("*" + pat)
			add(pat[1:])
		} else {
			add(pat)
			if strings.HasPrefix(pat, "*.") {
				add(pat[2:])
			}
		}
	}

	return strings.Join(items, ";")
}

func openInternetSettingsKey() (syscall.Handle, error) {
	subKey, err := syscall.UTF16PtrFromString(internetSettingsKey)
	if err != nil {
		return 0, err
	}
	var hKey syscall.Handle
	ret, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subKey)),
		0,
		uintptr(keyQueryValue|keySetValue),
		uintptr(unsafe.Pointer(&hKey)),
	)
	if ret != 0 {
		return 0, fmt.Errorf("打开系统代理注册表失败 (code=%d)", ret)
	}
	return hKey, nil
}

func regClose(hKey syscall.Handle) {
	_, _, _ = procRegCloseKey.Call(uintptr(hKey))
}

func regGetDWord(hKey syscall.Handle, name string) (uint32, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	var val uint32
	var valType uint32
	size := uint32(unsafe.Sizeof(val))
	ret, _, _ := procRegQueryValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret != 0 || valType != regDWord {
		return 0, false
	}
	return val, true
}

func regSetDWord(hKey syscall.Handle, name string, val uint32) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	ret, _, _ := procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		regDWord,
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Sizeof(val)),
	)
	if ret != 0 {
		return fmt.Errorf("RegSetValueExW(%s) failed: %d", name, ret)
	}
	return nil
}

func regGetString(hKey syscall.Handle, name string) (string, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	var valType uint32
	var size uint32
	ret, _, _ := procRegQueryValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if ret != 0 || valType != regSZ || size == 0 {
		return "", false
	}
	buf := make([]uint16, size/2+1)
	ret, _, _ = procRegQueryValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret != 0 {
		return "", false
	}
	return syscall.UTF16ToString(buf), true
}

func regSetString(hKey syscall.Handle, name, val string) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	u16, err := syscall.UTF16FromString(val)
	if err != nil {
		return err
	}
	ret, _, _ := procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		regSZ,
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)*2),
	)
	if ret != 0 {
		return fmt.Errorf("RegSetValueExW(%s) failed: %d", name, ret)
	}
	return nil
}

func regDeleteValue(hKey syscall.Handle, name string) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	ret, _, _ := procRegDeleteValueW.Call(uintptr(hKey), uintptr(unsafe.Pointer(namePtr)))
	if ret != 0 && ret != 2 { // 2 = ERROR_FILE_NOT_FOUND
		return fmt.Errorf("RegDeleteValueW(%s) failed: %d", name, ret)
	}
	return nil
}

func notifyWinInetProxyChange() {
	_, _, _ = procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}
