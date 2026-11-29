//go:build windows

// Package sysproxy flips the per-user Windows system proxy (the setting
// Chrome and Edge follow) to Twilight's local HTTP proxy. It never touches
// machine-level settings, needs no admin rights, and restores whatever the
// user had before.
//
// 0.3.0: the proxy address is passed in by the app (the HTTP proxy may
// shift to a fallback port when 8080 is already taken by another program),
// and every transition is logged — enable, restore and self-heal — so a
// "no internet after Twilight" report can be answered from twilight.log.
package sysproxy

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/windows/registry"

	"twilight/internal/logx"
)

const keyPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// ProxyPorts lists the loopback ports Twilight's HTTP proxy may bind to:
// the primary (8080) plus the fallbacks used when it is occupied. Only
// settings pointing at one of these are ever touched by SelfHeal — the
// user's own proxy configuration is never cleared.
var ProxyPorts = []string{"8080", "8081", "8082", "8083"}

var (
	wininet               = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOption = wininet.NewProc("InternetSetOptionW")
)

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

// Enable points the system proxy at addr and returns a restore function
// that puts the user's previous settings back.
func Enable(addr string) (restore func(), err error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath,
		registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil, fmt.Errorf("open internet settings: %w", err)
	}
	defer k.Close()

	oldEnable, _, _ := k.GetIntegerValue("ProxyEnable")
	oldServer, _, _ := k.GetStringValue("ProxyServer")
	logx.Infof("sysproxy: system proxy → %s (was ProxyEnable=%d, ProxyServer=%q)", addr, oldEnable, oldServer)

	restore = func() {
		rk, e := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
		if e != nil {
			logx.Errorf("sysproxy: restore failed: %v", e)
			return
		}
		defer rk.Close()
		_ = rk.SetDWordValue("ProxyEnable", uint32(oldEnable))
		if oldServer != "" {
			_ = rk.SetStringValue("ProxyServer", oldServer)
		}
		notify()
		logx.Infof("sysproxy: previous settings restored (ProxyEnable=%d, ProxyServer=%q)", oldEnable, oldServer)
	}

	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return nil, err
	}
	if err := k.SetStringValue("ProxyServer", addr); err != nil {
		return nil, err
	}
	notify()
	return restore, nil
}

// Disable turns the system proxy off (used for self-heal after a crash).
func Disable() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
		return err
	}
	notify()
	return nil
}

// IsEnabled reports the current system-proxy state.
func IsEnabled() (enabled bool) {
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, _ := k.GetIntegerValue("ProxyEnable")
	return v == 1
}

// SelfHeal clears a Twilight proxy setting left behind by a crash — but
// only if it points at a Twilight proxy port on loopback; the user's own
// settings are never touched.
func SelfHeal() {
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	server, _, _ := k.GetStringValue("ProxyServer")
	enabled, _, _ := k.GetIntegerValue("ProxyEnable")
	k.Close()
	if enabled == 1 && isTwilightServer(server) {
		logx.Warnf("sysproxy: self-heal — stale Twilight proxy setting found (%s, left by a previous run); turning system proxy off", server)
		if err := Disable(); err != nil {
			logx.Errorf("sysproxy: self-heal failed: %v", err)
		}
	}
}

// isTwilightServer reports whether a ProxyServer value points at a
// loopback port Twilight would have set.
func isTwilightServer(server string) bool {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return false // "http=..." override style was never written by us
	}
	if host != "127.0.0.1" && host != "localhost" {
		return false
	}
	for _, p := range ProxyPorts {
		if p == port {
			return true
		}
	}
	return false
}

// notify tells WinINET clients (browsers) that the settings changed.
func notify() {
	procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}
