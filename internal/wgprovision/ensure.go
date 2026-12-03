package wgprovision

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// DefaultConfigDir is where wg-quick looks for <iface>.conf.
const DefaultConfigDir = "/etc/wireguard"

// systemctlTimeout bounds one systemctl call. A wg-quick oneshot can sit for
// DefaultTimeoutStartSec (90 s) and `enable` additionally waits on the
// unit-file lock, while this runs on the startup path ahead of the relays and
// the admin panel — the one surface an operator has while diagnosing. Give up
// first and report it rather than going quiet for minutes.
const systemctlTimeout = 30 * time.Second

// Seams: production shells out, tests substitute. Kept unexported so the only
// way to reach systemd from outside this package is a real call.
var (
	wgLinkUp    = linkUp
	wgSystemctl = systemctl
)

func systemctl(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, systemctlTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
}

// linkUp reports whether iface exists AND is administratively up.
//
// Presence alone is not enough, and the gap is not academic — measured on the
// test host: `ip link set wg0 down` leaves the device listed by
// `ip -br link show` and still reported by `wg show all dump` with its listen
// port intact, yet the kernel has torn its UDP socket down, so the loopback
// hop answers ECONNREFUSED. That is indistinguishable from the interface being
// gone, which is the outage this package exists to prevent. Only the flags
// separate the two:
//
//	up:   wg0  UNKNOWN  <POINTOPOINT,NOARP,UP,LOWER_UP>
//	down: wg0  DOWN     <POINTOPOINT,NOARP>
//
// The operstate column reads UNKNOWN on a healthy wg device, so it must not be
// used for this. existingWGIfaces keeps counting down devices as occupied
// allocator slots on purpose and is left alone.
func linkUp(iface string) bool {
	if _, ok := ifaceIndex(iface); !ok {
		return false
	}
	out, err := exec.Command("ip", "-br", "link", "show", "dev", iface).CombinedOutput()
	if err != nil {
		return false
	}
	return hasUpFlag(string(out))
}

// hasUpFlag reads the <…> flags column of one `ip -br link show` line.
func hasUpFlag(brief string) bool {
	open := strings.IndexByte(brief, '<')
	if open < 0 {
		return false
	}
	close := strings.IndexByte(brief[open:], '>')
	if close < 0 {
		return false
	}
	for _, f := range strings.Split(brief[open+1:open+close], ",") {
		if strings.TrimSpace(f) == "UP" {
			return true
		}
	}
	return false
}

// EnsureInterfaceUp brings iface up if the host does not have it up, and
// enables it for boot. It returns true when it had to act.
//
// This is the reboot safety net. CreateInterface runs exactly once, when an
// inbound is created, so before this existed a host reboot left every
// configured interface gone with nothing to re-create it. The resulting
// failure is silent and expensive: the relay side keeps working end to end —
// TURN allocations come up, DTLS-SRTP handshakes succeed, the group
// assembles — and only the loopback hop into kernel WireGuard fails, with
// ECONNREFUSED, so the client reports "connected" and moves zero bytes.
// That cost a live outage on 2026-10-16.
//
// It never writes a conf file: the keys in an existing one are the only copy
// the clients' configs agree with, so a missing conf is reported, not papered
// over with a fresh keypair. For the same reason it does not reach for
// `ip link set up` on a device that exists but is down — that state is a human
// mid-surgery, and only wg-quick restores the addresses, routes and
// MASQUERADE rules that go with it. The caller gets a loud error instead.
func EnsureInterfaceUp(ctx context.Context, iface, configDir string) (bool, error) {
	if _, ok := ifaceIndex(iface); !ok {
		return false, fmt.Errorf("refusing to manage %q: not a wgN interface", iface)
	}
	if wgLinkUp(iface) {
		return false, nil
	}
	if configDir == "" {
		configDir = DefaultConfigDir
	}
	conf := filepath.Join(configDir, iface+".conf")
	if _, err := os.Stat(conf); err != nil {
		return false, fmt.Errorf("%s is not up and %s is missing — its keys are unrecoverable, recreate the inbound from the panel: %w", iface, conf, err)
	}
	if out, err := wgSystemctl(ctx, "enable", "--now", "wg-quick@"+iface); err != nil {
		return false, fmt.Errorf("systemctl enable --now wg-quick@%s: %w (%s)", iface, err, strings.TrimSpace(string(out)))
	}
	// wg-quick can exit 0 and leave nothing usable — and when the unit is
	// already active over a device someone took down by hand, `enable --now`
	// is a no-op. Trusting the exit code would declare a dead tunnel healthy.
	if !wgLinkUp(iface) {
		return false, fmt.Errorf("wg-quick@%s reported success but %s is still not up", iface, iface)
	}
	return true, nil
}
