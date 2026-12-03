package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/Pinnss/goloom-server/internal/inbound"
	"github.com/Pinnss/goloom-server/internal/wgprovision"
)

type ensureCall struct {
	iface string
	dir   string
}

// stubBoot replaces the host-touching seams. ensured records every ensure
// call; live is what the host reports afterwards.
func stubBoot(t *testing.T, brought map[string]bool, errs map[string]error, live []wgprovision.InterfaceInfo) *[]ensureCall {
	t.Helper()
	oldEnsure, oldInspect := ensureIface, inspectIfaces
	t.Cleanup(func() { ensureIface, inspectIfaces = oldEnsure, oldInspect })

	calls := &[]ensureCall{}
	ensureIface = func(_ context.Context, iface, dir string) (bool, error) {
		*calls = append(*calls, ensureCall{iface, dir})
		return brought[iface], errs[iface]
	}
	inspectIfaces = func() []wgprovision.InterfaceInfo { return live }
	return calls
}

func TestEnsureWGInterfacesSkipsDisabledAndManualInbounds(t *testing.T) {
	calls := stubBoot(t, nil, nil, []wgprovision.InterfaceInfo{
		{Name: "wg1", ListenPort: 51901},
	})
	var buf bytes.Buffer

	ensureWGInterfaces(context.Background(), []inbound.Spec{
		{Tag: "live", Enabled: true, WGInterface: "wg1", WGEndpoint: "127.0.0.1:51901"},
		{Tag: "off", Enabled: false, WGInterface: "wg7", WGEndpoint: "127.0.0.1:51907"},
		{Tag: "manual", Enabled: true, WGEndpoint: "10.0.0.1:51820"},
	}, log.New(&buf, "", 0))

	if len(*calls) != 1 || (*calls)[0].iface != "wg1" {
		t.Fatalf("ensure calls = %v, want only wg1", *calls)
	}
	// It states what it checked — the journal going quiet in front of a systemd
	// job is the thing we are fixing — but reports no problem.
	got := buf.String()
	if !strings.Contains(got, "checking wg1") {
		t.Errorf("log does not say what it checked: %q", got)
	}
	for _, bad := range []string{"NOT up", "could not", "refused", "brought up"} {
		if strings.Contains(got, bad) {
			t.Errorf("healthy host reported %q: %s", bad, got)
		}
	}
}

// Two inbounds can share an interface; enabling it twice is noise at best and
// a double unit start at worst.
func TestEnsureWGInterfacesEnsuresEachInterfaceOnce(t *testing.T) {
	calls := stubBoot(t, nil, nil, []wgprovision.InterfaceInfo{{Name: "wg1", ListenPort: 51901}})

	ensureWGInterfaces(context.Background(), []inbound.Spec{
		{Tag: "a", Enabled: true, WGInterface: "wg1", WGEndpoint: "127.0.0.1:51901"},
		{Tag: "b", Enabled: true, WGInterface: "wg1", WGEndpoint: "127.0.0.1:51901"},
	}, log.New(&bytes.Buffer{}, "", 0))

	if len(*calls) != 1 {
		t.Fatalf("ensure calls = %v, want exactly one", *calls)
	}
}

func TestEnsureWGInterfacesReportsWhatItRepaired(t *testing.T) {
	stubBoot(t, map[string]bool{"wg1": true}, nil, []wgprovision.InterfaceInfo{{Name: "wg1", ListenPort: 51901}})
	var buf bytes.Buffer

	ensureWGInterfaces(context.Background(), []inbound.Spec{
		{Tag: "vk-test", Enabled: true, WGInterface: "wg1", WGEndpoint: "127.0.0.1:51901"},
	}, log.New(&buf, "", 0))

	got := buf.String()
	for _, want := range []string{"wg1", "vk-test", "brought up"} {
		if !strings.Contains(got, want) {
			t.Errorf("log %q does not mention %q", got, want)
		}
	}
}

// A failure must not stop the other inbounds from being ensured, and must be
// loud: this is the state in which clients connect and carry nothing.
func TestEnsureWGInterfacesKeepsGoingAfterAFailure(t *testing.T) {
	calls := stubBoot(t,
		map[string]bool{"wg2": true},
		map[string]error{"wg1": errors.New("conf missing")},
		[]wgprovision.InterfaceInfo{{Name: "wg2", ListenPort: 51902}},
	)
	var buf bytes.Buffer

	ensureWGInterfaces(context.Background(), []inbound.Spec{
		{Tag: "broken", Enabled: true, WGInterface: "wg1", WGEndpoint: "127.0.0.1:51901"},
		{Tag: "fine", Enabled: true, WGInterface: "wg2", WGEndpoint: "127.0.0.1:51902"},
	}, log.New(&buf, "", 0))

	if len(*calls) != 2 {
		t.Fatalf("ensure calls = %v, want both interfaces attempted", *calls)
	}
	got := buf.String()
	if !strings.Contains(got, "conf missing") || !strings.Contains(got, "broken") {
		t.Errorf("failure not reported with its cause and inbound: %q", got)
	}
	if !strings.Contains(got, "wg1 is NOT up") {
		t.Errorf("log does not state that wg1 ends up down: %q", got)
	}
}

// An interface that is up on the wrong port fails exactly like a missing one:
// the relay dials a closed loopback port and every read is refused.
func TestEnsureWGInterfacesFlagsAPortMismatch(t *testing.T) {
	stubBoot(t, nil, nil, []wgprovision.InterfaceInfo{{Name: "wg1", ListenPort: 51999}})
	var buf bytes.Buffer

	ensureWGInterfaces(context.Background(), []inbound.Spec{
		{Tag: "vk-test", Enabled: true, WGInterface: "wg1", WGEndpoint: "127.0.0.1:51901"},
	}, log.New(&buf, "", 0))

	got := buf.String()
	if !strings.Contains(got, "51999") || !strings.Contains(got, "51901") {
		t.Errorf("mismatch log %q should name both ports", got)
	}
}

// An unparseable endpoint yields port 0; that is a config problem, not a
// reason to cry mismatch against every interface.
func TestEnsureWGInterfacesStaysQuietOnAnUnparseableEndpoint(t *testing.T) {
	stubBoot(t, nil, nil, []wgprovision.InterfaceInfo{{Name: "wg1", ListenPort: 51901}})
	var buf bytes.Buffer

	ensureWGInterfaces(context.Background(), []inbound.Spec{
		{Tag: "weird", Enabled: true, WGInterface: "wg1", WGEndpoint: "no-port-here"},
	}, log.New(&buf, "", 0))

	if strings.Contains(buf.String(), "refused") {
		t.Errorf("claimed a port mismatch from an unparseable endpoint: %q", buf.String())
	}
}

func TestEnsureWGInterfacesDoesNothingWithoutManagedInbounds(t *testing.T) {
	calls := stubBoot(t, nil, nil, nil)

	ensureWGInterfaces(context.Background(), nil, log.New(&bytes.Buffer{}, "", 0))
	ensureWGInterfaces(context.Background(), []inbound.Spec{{Tag: "manual", Enabled: true}}, log.New(&bytes.Buffer{}, "", 0))

	if len(*calls) != 0 {
		t.Errorf("ensure calls = %v, want none", *calls)
	}
}

// Bringing interfaces up waits on systemd. A shutdown arriving mid-sequence
// must stop the loop instead of working through every remaining unit.
func TestEnsureWGInterfacesStopsOnShutdown(t *testing.T) {
	calls := stubBoot(t, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var buf bytes.Buffer

	ensureWGInterfaces(ctx, []inbound.Spec{
		{Tag: "a", Enabled: true, WGInterface: "wg1", WGEndpoint: "127.0.0.1:51901"},
		{Tag: "b", Enabled: true, WGInterface: "wg2", WGEndpoint: "127.0.0.1:51902"},
	}, log.New(&buf, "", 0))

	if len(*calls) != 0 {
		t.Errorf("kept touching systemd after shutdown: %v", *calls)
	}
	if !strings.Contains(buf.String(), "shutting down") {
		t.Errorf("did not say why it stopped: %q", buf.String())
	}
}

// Each interface gets a line BEFORE its potentially slow ensure call, so an
// operator watching the journal during a stall sees which one is stuck.
func TestEnsureWGInterfacesAnnouncesBeforeItBlocks(t *testing.T) {
	var order []string
	oldEnsure, oldInspect := ensureIface, inspectIfaces
	t.Cleanup(func() { ensureIface, inspectIfaces = oldEnsure, oldInspect })

	var buf bytes.Buffer
	ensureIface = func(_ context.Context, iface, _ string) (bool, error) {
		// Whatever is in the log at this point was printed before the call.
		order = append(order, buf.String())
		return false, nil
	}
	inspectIfaces = func() []wgprovision.InterfaceInfo {
		return []wgprovision.InterfaceInfo{{Name: "wg1", ListenPort: 51901}}
	}

	ensureWGInterfaces(context.Background(), []inbound.Spec{
		{Tag: "vk-test", Enabled: true, WGInterface: "wg1", WGEndpoint: "127.0.0.1:51901"},
	}, log.New(&buf, "", 0))

	if len(order) != 1 || !strings.Contains(order[0], "wg1") {
		t.Errorf("nothing was logged before the ensure call: %q", order)
	}
}
