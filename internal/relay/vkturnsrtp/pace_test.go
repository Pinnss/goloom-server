package vkturnsrtp

import (
	"net"
	"testing"
)

// The declaration is the client telling the server which relay this
// connection rides, because the server cannot tell: it sees a source
// address. A round trip has to survive the wire exactly, 0 included — 0 is a
// real answer (no pacer at all) and not the absence of one.
func TestGroupPaceRoundTrips(t *testing.T) {
	for _, kib := range []int{0, 1, 247, 1500, groupPaceMaxKiB} {
		got, ok := ParseGroupPace(GroupPace(kib))
		if !ok {
			t.Fatalf("pace %d did not read back as a declaration", kib)
		}
		if got != kib {
			t.Errorf("pace %d read back as %d", kib, got)
		}
	}
}

// Out-of-range values are clamped rather than wrapped: a two-byte field that
// silently wrapped 65536 to 0 would turn "very fast" into "no pacer".
func TestGroupPaceClampsOutOfRange(t *testing.T) {
	if got, _ := ParseGroupPace(GroupPace(groupPaceMaxKiB + 1)); got != groupPaceMaxKiB {
		t.Errorf("an over-large pace read back as %d, want the %d ceiling", got, groupPaceMaxKiB)
	}
	if got, _ := ParseGroupPace(GroupPace(-5)); got != 0 {
		t.Errorf("a negative pace read back as %d, want 0", got)
	}
}

// The three sentinels share one family and must never be read as each other:
// a hello taken for a pace would leave the allocation ungrouped, and a pace
// taken for a hello would move the conn into a group named by a rate.
func TestSentinelsAreNotConfusedForEachOther(t *testing.T) {
	var id [groupIDLen]byte
	id[0] = 0xab
	hello := GroupHello(id)
	pace := GroupPace(247)

	if _, ok := ParseGroupPace(hello); ok {
		t.Error("a group hello was read as a pace declaration")
	}
	if _, ok := ParseGroupHello(pace); ok {
		t.Error("a pace declaration was read as a group hello")
	}
	if isProbePacket(pace) {
		t.Error("a pace declaration was read as a liveness probe")
	}
	if isProbePacket(hello) {
		t.Error("a group hello was read as a liveness probe")
	}
	// And an ordinary WireGuard datagram is none of them.
	wg := []byte{0x01, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef}
	if _, ok := ParseGroupPace(wg); ok {
		t.Error("a WireGuard datagram was read as a pace declaration")
	}
}

// A pace of zero lifts the pacer entirely. The member is then bounded only by
// its relay and the path — which is what an operator running their own TURN
// relay, with no per-allocation policer, is asking for.
func TestSetMemberPaceZeroLiftsThePacer(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	g := &connGroup{members: []*groupMember{{conn: c1, bucket: newTokenBucket(groupPacePerSec, groupPaceBurst)}}}

	// The default bucket refuses a burst far past its allowance.
	if g.members[0].bucket.take(10 * groupPaceBurst) {
		t.Fatal("the default bucket granted a burst well past its allowance")
	}
	if !g.setMemberPace(c1, 0) {
		t.Fatal("setMemberPace found no member for a conn that is in the group")
	}
	if g.members[0].bucket != nil {
		t.Error("a declared pace of 0 left a bucket in place")
	}
	// take() reads a nil bucket as "always has budget", so the member is no
	// longer paced at all.
	if !g.members[0].bucket.take(10 * groupPaceBurst) {
		t.Error("a member whose client declared no pacer is still being paced")
	}
}

// A declared rate replaces our own per-allocation default for THAT member —
// and only that member, since each connection rides its own relay.
func TestSetMemberPaceAppliesPerMember(t *testing.T) {
	a1, a2 := net.Pipe()
	defer a1.Close()
	defer a2.Close()
	b1, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()
	g := &connGroup{members: []*groupMember{
		{conn: a1, bucket: newTokenBucket(groupPacePerSec, groupPaceBurst)},
		{conn: b1, bucket: newTokenBucket(groupPacePerSec, groupPaceBurst)},
	}}

	if !g.setMemberPace(a1, 4096) {
		t.Fatal("setMemberPace found no member")
	}
	if got := g.members[0].bucket.rate; got != 4096*1024 {
		t.Errorf("member 0 rate is %v, want %v", got, float64(4096*1024))
	}
	if got := g.members[1].bucket.rate; got != groupPacePerSec {
		t.Errorf("member 1 rate changed to %v — a declaration must not reach another member", got)
	}
	// A declared rate below our burst keeps a burst it can actually spend.
	if !g.setMemberPace(b1, 1) {
		t.Fatal("setMemberPace found no member")
	}
	if g.members[1].bucket.burst < groupPaceBurst {
		t.Errorf("burst is %v, want at least %v so one MTU still fits",
			g.members[1].bucket.burst, float64(groupPaceBurst))
	}
}

// A declaration for a conn that has not joined a group yet has nothing to
// apply to, and must say so rather than silently succeed: the listener
// remembers it and re-applies it on the join.
func TestSetMemberPaceReportsAnUnknownConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	g := &connGroup{}
	if g.setMemberPace(c1, 100) {
		t.Error("setMemberPace claimed to have applied a pace to a conn in no group")
	}
}
