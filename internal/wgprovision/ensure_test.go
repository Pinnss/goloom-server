package wgprovision

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stubHost replaces the systemd/netlink seams for one test. up is the set of
// interfaces the host has UP; a successful enable adds the interface to it
// unless brokenUnit is set, which models wg-quick exiting 0 without leaving a
// usable interface — including the real case of an already-active unit over a
// device someone took down by hand.
func stubHost(t *testing.T, up map[string]bool, unitErr error, brokenUnit bool) *[][]string {
	t.Helper()
	oldUp, oldCtl := wgLinkUp, wgSystemctl
	t.Cleanup(func() { wgLinkUp, wgSystemctl = oldUp, oldCtl })

	calls := &[][]string{}
	wgLinkUp = func(iface string) bool { return up[iface] }
	wgSystemctl = func(_ context.Context, args ...string) ([]byte, error) {
		*calls = append(*calls, args)
		if unitErr != nil {
			return []byte("Job failed."), unitErr
		}
		if !brokenUnit && len(args) == 3 && args[0] == "enable" {
			up[strings.TrimPrefix(args[2], "wg-quick@")] = true
		}
		return nil, nil
	}
	return calls
}

func writeConf(t *testing.T, iface string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, iface+".conf"), []byte("[Interface]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEnsureInterfaceUpAlreadyUpIsANoop(t *testing.T) {
	calls := stubHost(t, map[string]bool{"wg1": true}, nil, false)

	brought, err := EnsureInterfaceUp(context.Background(), "wg1", writeConf(t, "wg1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if brought {
		t.Error("reported bringing up an interface that was already up")
	}
	if len(*calls) != 0 {
		t.Errorf("touched systemd for an interface already up: %v", *calls)
	}
}

func TestEnsureInterfaceUpBringsUpAndEnables(t *testing.T) {
	calls := stubHost(t, map[string]bool{}, nil, false)

	brought, err := EnsureInterfaceUp(context.Background(), "wg1", writeConf(t, "wg1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !brought {
		t.Error("brought=false although the interface was absent")
	}
	want := []string{"enable", "--now", "wg-quick@wg1"}
	if len(*calls) != 1 || !equal((*calls)[0], want) {
		t.Fatalf("systemctl calls = %v, want exactly one %v", *calls, want)
	}
}

// The unit must be ENABLED, not merely started: a plain start is what let a
// reboot silently strip every interface in the first place.
func TestEnsureInterfaceUpNeverJustStarts(t *testing.T) {
	calls := stubHost(t, map[string]bool{}, nil, false)

	if _, err := EnsureInterfaceUp(context.Background(), "wg1", writeConf(t, "wg1")); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, c := range *calls {
		if len(c) > 0 && c[0] == "start" {
			t.Errorf("used `systemctl start`, which does not survive a reboot: %v", c)
		}
	}
}

// A missing conf means the keypair the clients were issued is gone. Writing a
// fresh one would hand every client a config that no longer authenticates, so
// the only safe move is to report it.
func TestEnsureInterfaceUpRefusesWithoutAConf(t *testing.T) {
	calls := stubHost(t, map[string]bool{}, nil, false)

	brought, err := EnsureInterfaceUp(context.Background(), "wg1", t.TempDir())
	if err == nil {
		t.Fatal("expected an error when the conf file is missing")
	}
	if brought {
		t.Error("brought=true on a failure")
	}
	if len(*calls) != 0 {
		t.Errorf("tried to start a unit with no conf: %v", *calls)
	}
	if !strings.Contains(err.Error(), "wg1.conf") {
		t.Errorf("error does not name the missing file: %v", err)
	}
}

func TestEnsureInterfaceUpPropagatesUnitFailure(t *testing.T) {
	stubHost(t, map[string]bool{}, errors.New("exit status 1"), false)

	if _, err := EnsureInterfaceUp(context.Background(), "wg1", writeConf(t, "wg1")); err == nil {
		t.Fatal("expected the systemctl failure to surface")
	} else if !strings.Contains(err.Error(), "Job failed.") {
		t.Errorf("error drops systemd's own output: %v", err)
	}
}

// wg-quick can exit 0 and still leave nothing behind (a bad conf, a missing
// kernel module). Trusting the exit code would report success on a host that
// still carries no traffic.
func TestEnsureInterfaceUpVerifiesTheInterfaceAppeared(t *testing.T) {
	stubHost(t, map[string]bool{}, nil, true)

	brought, err := EnsureInterfaceUp(context.Background(), "wg1", writeConf(t, "wg1"))
	if err == nil {
		t.Fatal("expected an error when the interface is still absent after enable")
	}
	if brought {
		t.Error("brought=true although the interface never appeared")
	}
}

func TestEnsureInterfaceUpRejectsNonWGNames(t *testing.T) {
	for _, name := range []string{"", "ens3", "awg0", "wg", "wgA", "tun0"} {
		calls := stubHost(t, map[string]bool{}, nil, false)
		if _, err := EnsureInterfaceUp(context.Background(), name, writeConf(t, name)); err == nil {
			t.Errorf("%q accepted as a manageable interface", name)
		}
		if len(*calls) != 0 {
			t.Errorf("%q reached systemd: %v", name, *calls)
		}
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestIfaceIndex(t *testing.T) {
	for _, tc := range []struct {
		name string
		idx  int
		ok   bool
	}{
		{"wg0", 0, true},
		{"wg1", 1, true},
		{"wg42", 42, true},
		{"wg", 0, false}, // not slot 0 — a bare "wg" is someone else's link
		{"", 0, false},
		{"wgA", 0, false},
		{"awg0", 0, false},
		{"ens3", 0, false},
		{"wg1x", 0, false},
	} {
		idx, ok := ifaceIndex(tc.name)
		if ok != tc.ok || (ok && idx != tc.idx) {
			t.Errorf("ifaceIndex(%q) = (%d, %v), want (%d, %v)", tc.name, idx, ok, tc.idx, tc.ok)
		}
	}
}

// Measured live on the test host: these are the two real shapes of
// `ip -br link show dev wgN`. The operstate column reads UNKNOWN on a healthy
// wg device, so only the flags can be trusted.
func TestHasUpFlag(t *testing.T) {
	for _, tc := range []struct {
		brief string
		want  bool
	}{
		{"wg0              UNKNOWN        <POINTOPOINT,NOARP,UP,LOWER_UP> \n", true},
		{"wg0              DOWN           <POINTOPOINT,NOARP> \n", false},
		{"awg0             UNKNOWN        <POINTOPOINT,NOARP,UP,LOWER_UP> \n", true},
		{"ens3             UP             52:54:00:0b:c8:e9 <BROADCAST,MULTICAST,UP,LOWER_UP> \n", true},
		// "UP" must match a whole flag, never a substring of LOWER_UP.
		{"wg0              DOWN           <POINTOPOINT,NOARP,LOWER_UP> \n", false},
		{"wg0  UNKNOWN  POINTOPOINT,NOARP,UP\n", false},  // no <…> column at all
		{"wg0  UNKNOWN  <POINTOPOINT,NOARP,UP\n", false}, // unterminated
		{"", false},
	} {
		if got := hasUpFlag(tc.brief); got != tc.want {
			t.Errorf("hasUpFlag(%q) = %v, want %v", tc.brief, got, tc.want)
		}
	}
}

// The outage symptom is identical for a device that is merely DOWN: it stays
// in `ip link` and in `wg show` with its port, but its UDP socket is gone and
// the loopback hop is refused (verified on the host). So a down interface must
// be acted on, not skipped.
func TestEnsureInterfaceUpActsOnADownInterface(t *testing.T) {
	calls := stubHost(t, map[string]bool{"wg1": false}, nil, false)

	brought, err := EnsureInterfaceUp(context.Background(), "wg1", writeConf(t, "wg1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !brought {
		t.Error("treated a down interface as healthy")
	}
	if len(*calls) != 1 {
		t.Errorf("systemctl calls = %v, want one", *calls)
	}
}

// `enable --now` over an already-active unit whose device was taken down by
// hand is a no-op, so success must be judged by the interface, not the unit.
func TestEnsureInterfaceUpReportsAStillDownInterface(t *testing.T) {
	stubHost(t, map[string]bool{}, nil, true)

	_, err := EnsureInterfaceUp(context.Background(), "wg1", writeConf(t, "wg1"))
	if err == nil {
		t.Fatal("expected an error when the interface is still not up")
	}
	if !strings.Contains(err.Error(), "still not up") {
		t.Errorf("error does not say the interface is still down: %v", err)
	}
}

// The real systemctl call must be bounded, or a wedged systemd job stalls the
// whole startup path ahead of the relays and the admin panel.
func TestSystemctlHonoursItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := systemctl(ctx, "is-active", "nonexistent.service"); err == nil {
		t.Fatal("a cancelled context did not stop the call")
	}
}
