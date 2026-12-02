//go:build !windows

package main

// isAdmin reports whether the process can edit the route table.
//
// True everywhere but Windows, because the route manager is a no-op there
// (internal/tun/routes_other.go returns an empty RouteManager) so there is
// nothing to be privileged for.
//
// The old check said exactly this in its doc comment and did not do it: the
// Windows probe lived in a file with no build tag, so on Linux it compiled,
// always failed, and the client refused to start — which made it impossible
// to test an inbound from a Linux host, the obvious place to test one from.
func isAdmin() bool { return true }
