package vkturnsrtp

import (
	"context"
	"io"
	"log"
	"net"
	"testing"
	"time"

	"github.com/Pinnss/goloom-server/internal/relay"
)

// addrConn is a fakeSRTPConn that reports a real remote address, so the
// snapshot's per-relay aggregation can be exercised.
type addrConn struct {
	fakeSRTPConn
	remote string
}

func (c *addrConn) RemoteAddr() net.Addr { return stringAddr(c.remote) }

type stringAddr string

func (stringAddr) Network() string   { return "udp" }
func (s stringAddr) String() string  { return string(s) }
func newAddrConn(a string) *addrConn { return &addrConn{remote: a} }
func wgDial(c net.Conn) func() (net.Conn, error) {
	return func() (net.Conn, error) { return c, nil }
}

func joinAll(t *testing.T, reg *groupRegistry, id [groupIDLen]byte, announced bool, wg net.Conn, addrs ...string) *connGroup {
	t.Helper()
	var g *connGroup
	for _, a := range addrs {
		var err error
		g, _, err = reg.join(id, announced, newAddrConn(a), wgDial(wg), nil)
		if err != nil {
			t.Fatalf("join(%s): %v", a, err)
		}
	}
	return g
}

// The headline question: one client on many allocations must read as ONE
// client, with the allocations attributed to the relays they arrived through.
func TestSnapshotAggregatesAllocationsPerRelay(t *testing.T) {
	reg := newGroupRegistry()
	id := [groupIDLen]byte{0xab, 0xcd}
	joinAll(t, reg, id, true, &scriptedWGConn{},
		"95.163.34.150:1", "95.163.34.150:2", "95.163.34.150:3", "95.163.34.182:4")

	got := reg.snapshot()
	if len(got) != 1 {
		t.Fatalf("got %d clients, want 1 — four allocations are one client", len(got))
	}
	c := got[0]
	if c.Conns != 4 {
		t.Errorf("Conns = %d, want 4", c.Conns)
	}
	if !c.Announced {
		t.Error("Announced = false for a client that sent a hello")
	}
	if len(c.Relays) != 2 {
		t.Fatalf("Relays = %+v, want one entry per relay host", c.Relays)
	}
	// Sorted by address, ports dropped.
	if c.Relays[0].Addr != "95.163.34.150" || c.Relays[0].Conns != 3 {
		t.Errorf("Relays[0] = %+v, want 95.163.34.150 ×3", c.Relays[0])
	}
	if c.Relays[1].Addr != "95.163.34.182" || c.Relays[1].Conns != 1 {
		t.Errorf("Relays[1] = %+v, want 95.163.34.182 ×1", c.Relays[1])
	}
	if c.ID != "abcd00000000000000000000000000000000000000000000000000000000000000"[:2*groupIDLen] {
		t.Errorf("ID = %q, want the hex group id", c.ID)
	}
}

// A hello-less client gets a group per connection. Marking it is what stops
// an operator reading thirty rows as thirty devices.
func TestSnapshotMarksClientsThatNeverAnnouncedThemselves(t *testing.T) {
	reg := newGroupRegistry()
	joinAll(t, reg, [groupIDLen]byte{1}, false, &scriptedWGConn{}, "95.163.34.150:1")

	got := reg.snapshot()
	if len(got) != 1 {
		t.Fatalf("got %d clients, want 1", len(got))
	}
	if got[0].Announced {
		t.Error("Announced = true for an id we minted ourselves")
	}
}

// "Connected" and "carrying traffic" are different states, and the whole
// point of the panel is to tell them apart.
func TestSnapshotCountsTrafficInBothDirections(t *testing.T) {
	reg := newGroupRegistry()
	id := [groupIDLen]byte{0x11}
	g := joinAll(t, reg, id, true, &scriptedWGConn{}, "95.163.34.150:1")

	if silent := reg.snapshot()[0]; !silent.LastSeen.IsZero() {
		t.Error("a group that has carried nothing reports a LastSeen")
	}

	if err := g.writeUplink([]byte("0123456789")); err != nil {
		t.Fatalf("writeUplink: %v", err)
	}
	if err := g.writeUplink([]byte("012345")); err != nil {
		t.Fatalf("writeUplink: %v", err)
	}

	c := reg.snapshot()[0]
	if c.UpPackets != 2 || c.UpBytes != 16 {
		t.Errorf("uplink = %d pkts / %d bytes, want 2 / 16", c.UpPackets, c.UpBytes)
	}
	if c.LastSeen.IsZero() {
		t.Error("LastSeen still zero after carrying uplink")
	}
	if c.DownPackets != 0 || c.DownBytes != 0 {
		t.Errorf("downlink counted %d/%d with no downlink", c.DownPackets, c.DownBytes)
	}
}

func TestSnapshotCountsDownlinkThroughThePump(t *testing.T) {
	reg := newGroupRegistry()
	member := newAddrConn("95.163.34.150:1")
	wg := &scriptedWGConn{steps: []wgStep{
		{payload: []byte("downlink!")},
		{block: true},
	}}
	g, needPump, err := reg.join([groupIDLen]byte{0x22}, true, member, wgDial(wg), nil)
	if err != nil || !needPump {
		t.Fatalf("join: err=%v needPump=%v", err, needPump)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.runDownlink(ctx, func(string, error) {})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c := reg.snapshot()[0]; c.DownPackets == 1 {
			if c.DownBytes != uint64(len("downlink!")) {
				t.Errorf("DownBytes = %d, want %d", c.DownBytes, len("downlink!"))
			}
			if c.LastSeen.IsZero() {
				t.Error("LastSeen zero after a delivered downlink packet")
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("downlink never counted: %+v", reg.snapshot()[0])
}

// Newest first: the client an operator is looking for is the one that just
// connected.
func TestSnapshotListsNewestClientFirst(t *testing.T) {
	reg := newGroupRegistry()
	joinAll(t, reg, [groupIDLen]byte{0x01}, true, &scriptedWGConn{}, "95.163.34.150:1")
	time.Sleep(2 * time.Millisecond)
	joinAll(t, reg, [groupIDLen]byte{0x02}, true, &scriptedWGConn{}, "95.163.34.150:2")

	got := reg.snapshot()
	if len(got) != 2 {
		t.Fatalf("got %d clients, want 2 distinct groups", len(got))
	}
	if got[0].ID[:2] != "02" {
		t.Errorf("order = [%s %s], want the newer group first", got[0].ID[:2], got[1].ID[:2])
	}
}

// A retired group must leave the list; a panel that keeps showing a dropped
// client is worse than one that shows nothing.
func TestSnapshotDropsRetiredGroups(t *testing.T) {
	reg := newGroupRegistry()
	id := [groupIDLen]byte{0x33}
	g := joinAll(t, reg, id, true, &scriptedWGConn{}, "95.163.34.150:1")

	if len(reg.snapshot()) != 1 {
		t.Fatal("client missing before retire")
	}
	g.retire()
	if got := reg.snapshot(); len(got) != 0 {
		t.Errorf("retired group still listed: %+v", got)
	}
}

func TestRelayHost(t *testing.T) {
	for _, tc := range []struct {
		in   net.Addr
		want string
	}{
		{stringAddr("95.163.34.150:47938"), "95.163.34.150"},
		{stringAddr("[2001:db8::1]:443"), "2001:db8::1"},
		{stringAddr("no-port"), "no-port"},
		{nil, "?"},
	} {
		if got := relayHost(tc.in); got != tc.want {
			t.Errorf("relayHost(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// An idle client is still a connected client. Its liveness probe and repeated
// group hello never reach WireGuard — both `continue` before writeUplink — so
// if they do not count as contact, a perfectly healthy tunnel that happens to
// be carrying nothing reports its client as dead.
func TestIdleClientThatOnlyProbesStillCountsAsSeen(t *testing.T) {
	wg, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer wg.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &listener{
		cfg:    relay.Config{ConnectAddr: wg.LocalAddr().String()},
		log:    log.New(io.Discard, "", 0),
		ctx:    ctx,
		groups: newGroupRegistry(),
	}

	id := [groupIDLen]byte{0xfe, 0xed}
	probe := []byte{0xff, 'P', 'N', 'G', 0, 0, 0, 0, 0, 0, 0, 1}
	// Hello then probe, and NOT a single data packet — the idle case.
	conn := newScriptedSRTPConn(GroupHello(id), probe)
	go l.forwardUDP(conn)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got := l.groups.snapshot()
		if len(got) == 1 && !got[0].LastSeen.IsZero() {
			if got[0].UpPackets != 0 {
				t.Errorf("UpPackets = %d; a probe must not be counted as tunnelled traffic", got[0].UpPackets)
			}
			if d := time.Since(got[0].LastSeen); d < 0 || d > time.Minute {
				t.Errorf("LastSeen is %v away from now — stamp is not anchored sanely", d)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("idle client never registered as seen: %+v", l.groups.snapshot())
}

// The row cap renders only the first few clients, so a client that named
// itself must outrank hello-less stragglers — each of which is a group of one,
// and thirty of them would otherwise push the real answer out of sight.
func TestSnapshotRanksAnnouncedClientsAboveStragglers(t *testing.T) {
	reg := newGroupRegistry()
	// The announced client connects FIRST, so newest-first alone would bury it.
	joinAll(t, reg, [groupIDLen]byte{0xaa}, true, &scriptedWGConn{}, "95.163.34.150:1")
	for i := 1; i <= 5; i++ {
		time.Sleep(time.Millisecond)
		joinAll(t, reg, [groupIDLen]byte{byte(0xb0 + i)}, false, &scriptedWGConn{}, "95.163.34.150:2")
	}

	got := reg.snapshot()
	if len(got) != 6 {
		t.Fatalf("got %d groups, want 6", len(got))
	}
	if !got[0].Announced || got[0].ID[:2] != "aa" {
		t.Errorf("first row is %s (announced=%v), want the client that named itself",
			got[0].ID[:2], got[0].Announced)
	}
	for _, c := range got[1:] {
		if c.Announced {
			t.Errorf("an announced client sorted below a straggler: %+v", c)
		}
	}
}
