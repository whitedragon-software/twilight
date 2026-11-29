//go:build !windows

// Package sysproxy: on non-Windows builds the system-proxy toggle is a
// no-op; the local proxies remain usable when configured manually.
// Enable takes the proxy address for signature parity with Windows.
package sysproxy

import "errors"

// ProxyPorts mirrors the Windows fallback list so callers can display it.
var ProxyPorts = []string{"8080", "8081", "8082", "8083"}

// ErrUnsupported explains why Enable fails on this OS.
var ErrUnsupported = errors.New("Windows-only; configure the proxy manually in your browser or app")

// Enable always fails on non-Windows.
func Enable(addr string) (restore func(), err error) { return nil, ErrUnsupported }

// Disable is a no-op on non-Windows.
func Disable() error { return nil }

// IsEnabled always reports off on non-Windows.
func IsEnabled() (enabled bool) { return false }

// SelfHeal is a no-op on non-Windows.
func SelfHeal() {}
