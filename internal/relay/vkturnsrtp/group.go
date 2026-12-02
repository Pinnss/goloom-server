package vkturnsrtp

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Pinnss/goloom-server/internal/relay"
)

// A client opens N TURN allocations and spreads WireGuard datagrams across all
// of them. Each allocation arrives here as its own SRTP session, and each used
// to dial its OWN UDP socket towards the local WireGuard. That is what kept the
// downlink slow:
//
// kernel WireGuard tracks one endpoint per peer. With N sockets it saw N source
// addresses for the same peer and roamed the endpoint to whichever one it had
// authenticated last, so EVERY reply went out through a single allocation while
// the other N-1 sat idle — and one allocation is policed by VK at roughly
// 247 KiB/s. The roaming also flipped with each uplink packet, so replies
// arrived in bursts from alternating paths.
//
// A group fixes both halves. Members that announce the same id share ONE socket
// to WireGuard, so the peer endpoint is stable, and the replies coming back are
// then ours to spread: the pump round-robins them across members, each paced by
// its own token bucket so no single allocation is pushed past what VK will
// forward. Upstream measured this design going from 22.5 to 103 Mbit/s at 60
// allocations.
//
// Clients that never send a group hello keep the old behaviour — a group of one
// — so an older build still works, just without the spreading.

// Group hello: 0xff 'G' 'R' 'P' followed by a 16-byte group id, sent by the
// client on each SRTP conn right after its handshake. Same sentinel family as
// the liveness probe (0xff 'P' 'N' 'G') and, like it, never forwarded to
// WireGuard.
const (
	groupIDLen    = 16
	groupHelloLen = 4 + groupIDLen

	// groupPacePerSec is the per-allocation payload budget VK will actually
	// forward; groupPaceOnWire is the per-packet overhead counted against it.
	// Upstream measured delivery falling to ~98% at 260 KiB/s, so this sits
	// just under that knee.
	groupPacePerSec = 247 * 1024
	groupPaceBurst  = 16 * 1024
	groupPaceOnWire = 30

	// groupPaceWait / groupPaceWaitTries bound how long a reply waits for a
	// member to have budget before it is dropped: ~40 ms total, well inside
	// WireGuard's tolerance and far cheaper than an inner-TCP retransmit.
	groupPaceWait      = 4 * time.Millisecond
	groupPaceWaitTries = 10

	groupWriteTimeout = 5 * time.Second
)

var groupHelloMagic = [4]byte{0xff, 'G', 'R', 'P'}

// GroupHello builds the hello a client sends to join id.
func GroupHello(id [groupIDLen]byte) []byte {
	out := make([]byte, 0, groupHelloLen)
	out = append(out, groupHelloMagic[:]...)
	return append(out, id[:]...)
}

// Pace declaration: 0xff 'P' 'A' 'C' followed by the rate in KiB/s as two
// big-endian bytes, zero-padded to the group hello's length.
//
// It exists because the CLIENT is the only side that knows which relay a
// connection rides. The server sees a source address — a relay's — and has no
// way to tell VK's, with its ~247 KiB/s per-allocation budget, from an
// operator's own relay that has no per-allocation policer at all. So the
// client declares the budget its relay list names for that connection
// (host:port:quota:pace — see [wgclient.TURNRelay]) and the server paces that
// member's downlink to it instead of to [groupPacePerSec].
//
// Same sentinel family and same length as the group hello, so a server built
// before this forwards it to WireGuard, which drops it as a malformed
// message: one 20-byte packet per session, nothing worse. Ported from
// anton48/vk-turn-proxy-ios (its groupPaceMagic) so one client can speak to
// either server.
var groupPaceMagic = [4]byte{0xff, 'P', 'A', 'C'}

// groupPaceMaxKiB is the declaration's ceiling, set by its two-byte field.
const groupPaceMaxKiB = 0xffff

// GroupPace builds the declaration for a per-connection budget of kib KiB/s.
// Zero declares NO pacer, which is what an operator's own relay wants.
func GroupPace(kib int) []byte {
	if kib < 0 {
		kib = 0
	}
	if kib > groupPaceMaxKiB {
		kib = groupPaceMaxKiB
	}
	out := make([]byte, groupHelloLen)
	copy(out, groupPaceMagic[:])
	binary.BigEndian.PutUint16(out[4:6], uint16(kib))
	return out
}

// ParseGroupPace returns the rate in KiB/s carried by p, if p is a pace
// declaration. A rate of zero is a real answer — no pacer — so the bool is
// what distinguishes it from "not a declaration".
func ParseGroupPace(p []byte) (int, bool) {
	if len(p) < groupHelloLen {
		return 0, false
	}
	for i, b := range groupPaceMagic {
		if p[i] != b {
			return 0, false
		}
	}
	return int(binary.BigEndian.Uint16(p[4:6])), true
}

// setMemberPace re-rates conn's downlink bucket to the budget its client
// declared. A rate of 0 lifts the pacer entirely — the member is then bounded
// only by what its relay and the path will carry.
//
// Reports whether a member was found: a declaration that arrives before this
// conn has joined a group has no member to apply to, and the caller re-applies
// it once it has joined.
func (g *connGroup) setMemberPace(conn net.Conn, kib int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, m := range g.members {
		if m.conn != conn {
			continue
		}
		if kib <= 0 {
			m.bucket = nil // no pacer; take() reads nil as "always has budget"
			return true
		}
		rate := float64(kib) * 1024
		burst := rate
		if burst < groupPaceBurst {
			burst = groupPaceBurst
		}
		m.bucket = newTokenBucket(rate, burst)
		return true
	}
	return false
}

// ParseGroupHello returns the group id carried by p, if p is a group hello.
func ParseGroupHello(p []byte) ([groupIDLen]byte, bool) {
	var id [groupIDLen]byte
	if len(p) < groupHelloLen {
		return id, false
	}
	for i, b := range groupHelloMagic {
		if p[i] != b {
			return id, false
		}
	}
	copy(id[:], p[4:groupHelloLen])
	return id, true
}

// tokenBucket paces one member. Tokens are bytes, refilled at rate and capped
// at burst.
type tokenBucket struct {
	mu       sync.Mutex
	tokens   float64
	burst    float64
	rate     float64
	lastFill time.Time
}

func newTokenBucket(rate, burst float64) *tokenBucket {
	return &tokenBucket{tokens: burst, burst: burst, rate: rate, lastFill: time.Now()}
}

// take removes n bytes if they are available, reporting whether it could.
//
// A nil bucket is NO PACER and always has budget. That is how a member whose
// client declared a pace of zero is carried (see [connGroup.setMemberPace]):
// the alternative — a bucket with an enormous rate — would still refill on a
// clock and still refuse a burst, which is exactly what a relay with no
// per-allocation policer should not be made to wait for.
func (t *tokenBucket) take(n int) bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if el := now.Sub(t.lastFill).Seconds(); el > 0 {
		t.tokens += el * t.rate
		if t.tokens > t.burst {
			t.tokens = t.burst
		}
		t.lastFill = now
	}
	want := float64(n)
	if t.tokens < want {
		return false
	}
	t.tokens -= want
	return true
}

// connGroup is one client's set of SRTP conns plus the single socket they share
// towards the local WireGuard.
type connGroup struct {
	id  [groupIDLen]byte
	log *log.Logger
	reg *groupRegistry // so a pump that cannot recover can retire the group

	// announced and since are set at construction and never mutated, so the
	// admin snapshot reads them without the mutex. announced records whether
	// the id came from a client hello or was minted here for a client that
	// never sent one — the difference between "one device on 30 allocations"
	// and "30 rows that are really one device".
	announced bool
	since     time.Time

	// wgConn is the shared socket: every member writes uplink into it, and one
	// pump goroutine reads the downlink out of it.
	wgConn net.Conn

	mu      sync.Mutex
	members []*groupMember
	pumping bool
	closed  bool
	done    chan struct{} // closed when the group is torn down

	Delivered atomic.Uint64 // downlink packets handed to a member
	Dropped   atomic.Uint64 // downlink packets no member could take in time
	DownBytes atomic.Uint64 // downlink payload bytes handed to a member
	UpPackets atomic.Uint64 // uplink packets written into the shared socket
	UpBytes   atomic.Uint64 // uplink payload bytes written into the shared socket

	// lastSeen is unix nanos of the last packet in either direction. Zero
	// until the group carries something, which is itself the answer to
	// "is this client connected or merely attached".
	lastSeen atomic.Int64
}

// procStart anchors lastSeen to the MONOTONIC clock. Storing a wall-clock
// unix stamp and reading it back with time.Unix drops the monotonic reading,
// so an NTP step would make a client that was seen a moment ago look hours
// stale (or in the future) and repaint the whole panel.
var procStart = time.Now()

// touch records contact from this group's client — any packet in either
// direction, including the liveness probe and the group hello, which never
// reach WireGuard but are still the client speaking.
func (g *connGroup) touch() { g.lastSeen.Store(int64(time.Since(procStart))) }

type groupMember struct {
	conn   net.Conn
	bucket *tokenBucket
}

// groupRegistry keeps the live groups for one listener.
type groupRegistry struct {
	mu     sync.Mutex
	groups map[[groupIDLen]byte]*connGroup
}

func newGroupRegistry() *groupRegistry {
	return &groupRegistry{groups: make(map[[groupIDLen]byte]*connGroup)}
}

// join adds conn to the group named id, creating the group (and its shared
// socket, via dial) on first use. It reports whether the caller must start the
// downlink pump — which is true both for a brand-new group and for one whose
// pump has exited while members remain. The pump must NOT be tied to the
// joining member's lifetime: it serves the whole group, and an earlier design
// that let the creating member's teardown cancel it left groups with members
// and no downlink at all.
func (r *groupRegistry) join(id [groupIDLen]byte, announced bool, conn net.Conn, dial func() (net.Conn, error), lg *log.Logger) (*connGroup, bool, error) {
	r.mu.Lock()
	g, ok := r.groups[id]
	if !ok {
		wgConn, err := dial()
		if err != nil {
			r.mu.Unlock()
			return nil, false, err
		}
		g = &connGroup{
			id:        id,
			announced: announced,
			since:     time.Now(),
			log:       lg,
			reg:       r,
			wgConn:    wgConn,
			done:      make(chan struct{}),
		}
		r.groups[id] = g
	}
	r.mu.Unlock()

	g.mu.Lock()
	if g.closed {
		// Raced with the last member leaving; the caller retries with a fresh
		// group rather than joining a corpse.
		g.mu.Unlock()
		return nil, false, net.ErrClosed
	}
	g.members = append(g.members, &groupMember{
		conn:   conn,
		bucket: newTokenBucket(groupPacePerSec, groupPaceBurst),
	})
	needPump := !g.pumping
	g.pumping = needPump || g.pumping
	n := len(g.members)
	g.mu.Unlock()

	if lg != nil {
		lg.Printf("vkturnsrtp: group %x: %d member(s) after join", id[:4], n)
	}
	return g, needPump, nil
}

// pumpStopped marks the group as needing a pump again. Called by runDownlink on
// its way out so a later join can restart it instead of the group going deaf.
func (g *connGroup) pumpStopped() {
	g.mu.Lock()
	if !g.closed {
		g.pumping = false
	}
	g.mu.Unlock()
}

// dropMember removes one member, e.g. after a write to it failed. Leaving a
// dead member in the rotation black-holes its 1/N share of the downlink until
// its session times out, which can be half an hour.
func (g *connGroup) dropMember(conn net.Conn) {
	g.mu.Lock()
	for i, m := range g.members {
		if m.conn == conn {
			g.members = append(g.members[:i], g.members[i+1:]...)
			break
		}
	}
	left := len(g.members)
	g.mu.Unlock()
	if g.log != nil {
		g.log.Printf("vkturnsrtp: group %x: dropped an unwritable member, %d left", g.id[:4], left)
	}
}

// retire takes a group out of service after its shared socket failed, closing
// the members so the clients notice and rebuild. Unlike leave it does not wait
// for the group to empty — the point is that the members cannot be served.
func (g *connGroup) retire() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	g.pumping = false
	close(g.done)
	members := g.members
	g.members = nil
	g.mu.Unlock()

	if g.reg != nil {
		g.reg.mu.Lock()
		if cur, ok := g.reg.groups[g.id]; ok && cur == g {
			delete(g.reg.groups, g.id)
		}
		g.reg.mu.Unlock()
	}
	_ = g.wgConn.Close()
	for _, m := range members {
		_ = m.conn.Close()
	}
	if g.log != nil {
		g.log.Printf("vkturnsrtp: group %x retired after a shared-socket failure (%d member(s) dropped, delivered=%d dropped=%d)",
			g.id[:4], len(members), g.Delivered.Load(), g.Dropped.Load())
	}
}

// wgHopHint names the one cause of ECONNREFUSED on the shared socket that is
// worth spelling out: the kernel WireGuard interface this inbound forwards
// into is not up, so the loopback hop has no listener. Everything upstream —
// TURN allocations, DTLS-SRTP, group assembly — keeps succeeding, so without
// the hint the line reads as a transient socket error while the real fault is
// one `systemctl status wg-quick@wgN` away. Cost a live outage on 2026-10-16.
func wgHopHint(err error) error {
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return err
	}
	return fmt.Errorf("%w — the WireGuard interface for this inbound is probably DOWN (check `wg show` and `systemctl status wg-quick@<iface>`)", err)
}

// leave removes conn from the group and tears the group down once empty.
func (r *groupRegistry) leave(g *connGroup, conn net.Conn) {
	g.mu.Lock()
	for i, m := range g.members {
		if m.conn == conn {
			g.members = append(g.members[:i], g.members[i+1:]...)
			break
		}
	}
	if len(g.members) > 0 || g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	g.pumping = false
	close(g.done)
	g.mu.Unlock()

	r.mu.Lock()
	if cur, ok := r.groups[g.id]; ok && cur == g {
		delete(r.groups, g.id)
	}
	r.mu.Unlock()

	_ = g.wgConn.Close()
	if g.log != nil {
		g.log.Printf("vkturnsrtp: group %x closed (delivered=%d dropped=%d)",
			g.id[:4], g.Delivered.Load(), g.Dropped.Load())
	}
}

// writeUplink forwards one client packet into the shared WireGuard socket.
func (g *connGroup) writeUplink(b []byte) error {
	if err := g.wgConn.SetWriteDeadline(time.Now().Add(srtpIdleDeadline)); err != nil {
		return err
	}
	n, err := g.wgConn.Write(b)
	if err != nil {
		// Hinted here rather than at the call site: a connected UDP socket
		// latches the ICMP port-unreachable into sk_err, and whichever
		// operation touches the socket next consumes it — the write path at
		// least as often as the pump's read, and the write path is the one
		// that repeats per session.
		return wgHopHint(err)
	}
	g.UpPackets.Add(1)
	g.UpBytes.Add(uint64(n))
	g.touch()
	return nil
}

// pickMember returns the next member that can afford n bytes, round-robining
// from cursor so no member is favoured.
func (g *connGroup) pickMember(cursor *int, n int) *groupMember {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.members) == 0 {
		return nil
	}
	for i := 0; i < len(g.members); i++ {
		*cursor = (*cursor + 1) % len(g.members)
		if m := g.members[*cursor]; m.bucket.take(n + groupPaceOnWire) {
			return m
		}
	}
	return nil
}

// runDownlink reads replies from the shared WireGuard socket and spreads them
// across the group's members. One goroutine per group.
func (g *connGroup) runDownlink(ctx context.Context, onErr func(string, error)) {
	defer g.pumpStopped()
	buf := make([]byte, 1600)
	cursor := 0
	var lastDeadline time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-g.done:
			return
		default:
		}
		if time.Since(lastDeadline) > srtpDeadlineRearm {
			if err := g.wgConn.SetReadDeadline(time.Now().Add(srtpIdleDeadline)); err != nil {
				onErr("set group wg read deadline", err)
				return
			}
			lastDeadline = time.Now()
		}
		n, err := g.wgConn.Read(buf)
		if err != nil {
			// A read deadline expiring means the tunnel was quiet, not that the
			// socket died — and the pump is irreplaceable while members remain:
			// it is started only by groupRegistry.join, which only runs when a
			// NEW conn arrives, so returning here left the whole group with
			// members and no downlink at all, silently and forever.
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				lastDeadline = time.Time{} // force a re-arm and keep serving
				continue
			}
			onErr("group wg read", wgHopHint(err))
			// The shared socket is genuinely gone. Retire the group so the
			// members' next write fails and each client's watchdog rebuilds its
			// slot — which re-joins and dials a working socket. Staying up would
			// keep a tunnel that looks healthy and receives nothing.
			g.retire()
			return
		}

		// Every member saturated: hold briefly rather than dropping on the
		// first try — the buckets refill continuously.
		var m *groupMember
		for attempt := 0; attempt < groupPaceWaitTries; attempt++ {
			if m = g.pickMember(&cursor, n); m != nil {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-g.done:
				return
			case <-time.After(groupPaceWait):
			}
		}
		if m == nil {
			g.Dropped.Add(1)
			continue
		}
		if err := m.conn.SetWriteDeadline(time.Now().Add(groupWriteTimeout)); err != nil {
			onErr("set group member write deadline", err)
			g.dropMember(m.conn)
			g.Dropped.Add(1)
			continue
		}
		if _, err := m.conn.Write(buf[:n]); err != nil {
			onErr("group member write", err)
			g.dropMember(m.conn)
			g.Dropped.Add(1)
			continue
		}
		g.Delivered.Add(1)
		g.DownBytes.Add(uint64(n))
		g.touch()
	}
}

// snapshot describes the group for the admin surface. It takes g.mu only for
// the member list; the counters are atomic and the identity fields are
// immutable after construction.
func (g *connGroup) snapshot() relay.ClientStatus {
	g.mu.Lock()
	byRelay := make(map[string]int, 2)
	for _, m := range g.members {
		byRelay[relayHost(m.conn.RemoteAddr())]++
	}
	conns := len(g.members)
	g.mu.Unlock()

	relays := make([]relay.RelayUse, 0, len(byRelay))
	for addr, n := range byRelay {
		relays = append(relays, relay.RelayUse{Addr: addr, Conns: n})
	}
	sort.Slice(relays, func(i, j int) bool { return relays[i].Addr < relays[j].Addr })

	cs := relay.ClientStatus{
		ID:          hex.EncodeToString(g.id[:]),
		Announced:   g.announced,
		Conns:       conns,
		Relays:      relays,
		Since:       g.since,
		UpPackets:   g.UpPackets.Load(),
		UpBytes:     g.UpBytes.Load(),
		DownPackets: g.Delivered.Load(),
		DownBytes:   g.DownBytes.Load(),
		DownDropped: g.Dropped.Load(),
	}
	if d := g.lastSeen.Load(); d > 0 {
		cs.LastSeen = procStart.Add(time.Duration(d))
	}
	return cs
}

// relayHost drops the ephemeral port: the port identifies one allocation, the
// host identifies which VK relay the client reached us through, and that is
// the part worth aggregating — VK hands out two per identity and a client that
// is only using one is a client at half throughput.
func relayHost(a net.Addr) string {
	if a == nil {
		return "?"
	}
	s := a.String()
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

// snapshot lists every live group, newest first. Never holds r.mu while
// taking a group's own lock.
func (r *groupRegistry) snapshot() []relay.ClientStatus {
	r.mu.Lock()
	live := make([]*connGroup, 0, len(r.groups))
	for _, g := range r.groups {
		live = append(live, g)
	}
	r.mu.Unlock()

	out := make([]relay.ClientStatus, 0, len(live))
	for _, g := range live {
		out = append(out, g.snapshot())
	}
	// Announced first, then newest. A hello-less client gets a group PER
	// CONNECTION, so thirty of them would otherwise crowd the one client that
	// named itself out of the rendered rows — newest-first alone sorts the
	// answer off the bottom of the list.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Announced != out[j].Announced {
			return out[i].Announced
		}
		if !out[i].Since.Equal(out[j].Since) {
			return out[i].Since.After(out[j].Since)
		}
		return out[i].ID < out[j].ID
	})
	return out
}
