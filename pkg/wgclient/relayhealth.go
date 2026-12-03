// The standing of every TURN relay the pool dials, by host:port.
//
// The fact this file exists to record: a relay can allocate perfectly well
// and still not carry our peer. Two ways it shows:
//
//   - the relay REFUSES the permission for our peer — it answers
//     CreatePermission with an error, in milliseconds. That is the relay's own
//     word that it will not relay to this address (an allow-list that does not
//     name the goloom server, VK policy on the peer's network). It needs no
//     witness: nobody but this relay decides it, so the mark goes on at once;
//   - the relay GRANTS the permission and the DTLS-SRTP handshake then times
//     out. Here the relay's word is not enough, because a goloom server that
//     is simply down looks exactly the same on every relay. So a timeout marks
//     the relay only with EVIDENCE that the server is up: ANOTHER relay
//     carried a handshake at or after this attempt began. Without that
//     evidence nothing is marked — the slot retries, as it always did.
//
// Both are ported from anton48/vk-turn-proxy-ios (pkg/proxy/peerrefused.go,
// relayhandshake.go, relayhealth.go) and both are about the PEER leg. What is
// deliberately NOT ported: their much larger machinery for judging a relay
// that never answered an Allocate at all, which needs a model of whether the
// local network works (their relayEvidenceWindow / pathSpoke / silent-streak
// rules). Our pool has a simpler shape for it — a slot whose allocate fails
// just moves to the next candidate, and its identity's quota is what bounds
// the damage — so the extra apparatus would be rules without a caller.
//
// A mark does not expire on a clock. A marked relay is dialled again only
// when it comes up for a RECOVERY CHECK: the earliest-due mark, one slot at a
// time, at growing intervals ([probeBackoff]: a minute, doubling to half an
// hour), reserved for the slot that drew it ([relayProbeClaim]) so the others
// do not pile onto the same dead relay. A session that comes up through a
// marked relay clears the mark — a relay whose allow-list was mended returns
// to use by itself. A path change clears every mark, because the old verdicts
// say nothing about the network we are on now. Marks live in memory only.
//
// Not safe for concurrent use: the pool holds its own mutex across every call.

package wgclient

import (
	"sort"
	"time"
)

const (
	// relayProbeBackoffMin / Max bound the growing interval between recovery
	// checks of a marked relay.
	relayProbeBackoffMin = time.Minute
	relayProbeBackoffMax = 30 * time.Minute

	// relayEvidenceWindow is how far BEFORE a failed attempt another relay's
	// success still counts as proof that the far side is reachable.
	//
	// It cannot be zero — "the witness answered while this attempt was in
	// flight" — even though that is the stricter, more obviously sound rule.
	// Our pool dials its slots SERIALLY, so a success never overlaps a
	// failure: each one lands in the gap between two attempts. Measured on
	// the phone 2026-11-21, with an unroutable relay first in the list, that
	// cost every third slot a full 5 s dial timeout and nothing was ever
	// marked — the connect took 35 s instead of 5. (Upstream can afford the
	// strict rule because it dials in parallel.)
	//
	// A minute is long enough to span the gap between two slots and short
	// enough that a network which died a while ago cannot stand as a witness.
	relayEvidenceWindow = time.Minute

	// relayProbeClaim is how long a recovery check is reserved for the one
	// slot that drew it — one allocate plus one handshake, with room to
	// spare — so a second slot does not spend its attempt on the same relay
	// before the first has reported.
	relayProbeClaim = 45 * time.Second
)

// probeBackoff is how long after its n-th recovery check a marked relay comes
// up again: a minute, doubling to [relayProbeBackoffMax].
func probeBackoff(retries int) time.Duration {
	d := relayProbeBackoffMin
	for i := 0; i < retries && d < relayProbeBackoffMax; i++ {
		d *= 2
	}
	if d > relayProbeBackoffMax {
		d = relayProbeBackoffMax
	}
	return d
}

// peerMark is what is known about a relay that would not carry our peer.
type peerMark struct {
	since   time.Time // when the mark went on — the oldest mark is checked first
	next    time.Time // earliest next recovery check
	retries int       // recovery checks handed out since the mark
	claimed time.Time // a recovery check is out on this relay until then
	refused bool      // the relay refused the permission itself, rather than timing out
}

// relayHealth records which relays would not carry our peer.
type relayHealth struct {
	marks map[string]*peerMark

	// lastPeerOK / lastPeerOKRelay are the latest handshake that CAME UP and
	// the relay it came up through. They are the evidence a timeout is judged
	// by: the server answered through someone else while this attempt was in
	// flight, so the silence was this relay's and not the server's.
	lastPeerOK      time.Time
	lastPeerOKRelay string

	// pathChangedAt is when the path last changed. An attempt that BEGAN
	// before it belongs to the old network: its late failure is no verdict on
	// the new one and its late success no evidence for it.
	pathChangedAt time.Time

	// altClaimed / altNext / altRetries ration the SPECULATIVE second
	// attempt — the one taken when a timeout marked nothing, so there is no
	// evidence the first relay was at fault.
	//
	// It has to be rationed because the case it cannot tell itself apart from
	// is "the goloom server is down", where every relay times out. Un-
	// rationed, each of twenty slots would spend two full handshake budgets
	// instead of one and double an already hopeless connect. One slot at a
	// time explores, for [relayProbeClaim], on the same growing interval a
	// recovery check uses — enough to find the one relay that can reach the
	// server, which is what the first slot to look does.
	altClaimed time.Time
	altNext    time.Time
	altRetries int

	now func() time.Time // swapped by tests
}

func newRelayHealth() *relayHealth {
	return &relayHealth{marks: map[string]*peerMark{}, now: time.Now}
}

// markPeerRefused records the relay's own refusal of a permission for our
// peer. It needs no witness, so the mark goes on at once. Reports whether
// this call set it (false: it was marked already).
func (h *relayHealth) markPeerRefused(addr string, start time.Time) bool {
	if addr == "" || start.Before(h.pathChangedAt) {
		return false
	}
	return h.mark(addr, true)
}

// markPeerFailed records an attempt on addr, begun at start, that did not
// reach our peer — the relay never answered the allocate, or it allocated and
// the handshake then timed out. The two are one fact here: this relay did not
// carry the peer.
//
// It marks the relay ONLY with evidence that the far side is up: another
// relay carried a handshake at or after start. Without that witness the
// failure says as much about the local network, or about a goloom server that
// is simply down, as it does about this relay.
//
// Allocate silence has to be judged here too, not only handshake timeouts.
// A relay going quiet is the ordinary way a self-hosted one dies, and it is
// the whole case the relay list exists for ("mine first, VK behind"). Left
// unmarked, every slot re-dialled the dead address first and paid its full
// dial timeout, for the life of the tunnel.
func (h *relayHealth) markPeerFailed(addr string, start time.Time) bool {
	if addr == "" || start.Before(h.pathChangedAt) {
		return false
	}
	if h.lastPeerOKRelay == "" || h.lastPeerOKRelay == addr ||
		h.lastPeerOK.Before(start.Add(-relayEvidenceWindow)) {
		// No witness: for all this side can tell the goloom server is down,
		// and marking every relay for that would leave the tunnel with
		// nowhere to go but the slow recovery checks. Note the window — a
		// success from just BEFORE this attempt still counts; see
		// [relayEvidenceWindow] for why it has to.
		return false
	}
	return h.mark(addr, false)
}

// mark is the one body both ways in go through.
func (h *relayHealth) mark(addr string, refused bool) bool {
	if m := h.marks[addr]; m != nil {
		// Already marked: a repeat says nothing new, and must not push the
		// recovery schedule out — late failures of attempts begun before the
		// mark arrive by the handful from parallel slots.
		return false
	}
	now := h.now()
	h.marks[addr] = &peerMark{since: now, next: now.Add(probeBackoff(0)), refused: refused}
	return true
}

// notePeerUp records a handshake that came up through addr: the server
// answered through this relay. It clears the relay's mark — the recovery
// check passed — and stands as the evidence a later timeout elsewhere is
// judged by. Reports whether a mark was cleared.
//
// An accepted allocation is NOT this word, nor is a granted permission: the
// relay that refused the permission had accepted the allocation too. Only the
// peer answering counts.
func (h *relayHealth) notePeerUp(addr string, start time.Time) bool {
	if addr == "" || start.Before(h.pathChangedAt) {
		return false
	}
	now := h.now()
	if now.After(h.lastPeerOK) {
		h.lastPeerOK, h.lastPeerOKRelay = now, addr
	}
	// Something works, so exploring is cheap again: the next slot that needs
	// an alternate gets one without waiting out a backoff earned while
	// nothing was reaching the server at all. The outstanding CLAIM goes too —
	// it is there to keep two slots from exploring at once, and a relay that
	// has just carried the peer has settled whatever that exploration was for.
	h.altClaimed, h.altNext, h.altRetries = time.Time{}, time.Time{}, 0
	if _, marked := h.marks[addr]; !marked {
		return false
	}
	delete(h.marks, addr)
	return true
}

// claimSpeculativeAlt hands out the right to spend one more attempt on
// another relay when nothing was marked — so nothing is known to be wrong
// with the relay that just failed. False means this slot gives up now and
// waits for its own redial backoff instead.
func (h *relayHealth) claimSpeculativeAlt() bool {
	now := h.now()
	if now.Before(h.altClaimed) || now.Before(h.altNext) {
		return false
	}
	h.altClaimed = now.Add(relayProbeClaim)
	h.altNext = now.Add(probeBackoff(h.altRetries))
	h.altRetries++
	return true
}

// marked reports whether addr would not carry our peer, as far as is known.
func (h *relayHealth) marked(addr string) bool {
	_, ok := h.marks[addr]
	return ok
}

// markReason says why addr is marked, for the log line that explains where a
// slot went. Empty when it is not marked.
func (h *relayHealth) markReason(addr string) string {
	m := h.marks[addr]
	switch {
	case m == nil:
		return ""
	case m.refused:
		return "it refused the permission for our peer"
	default:
		return "its handshake timed out while another relay carried the peer"
	}
}

// pathChanged clears every mark: the network is a different one, so what was
// learned about these relays on the old path says nothing here.
func (h *relayHealth) pathChanged() {
	h.marks = map[string]*peerMark{}
	h.lastPeerOK, h.lastPeerOKRelay = time.Time{}, ""
	h.altClaimed, h.altNext, h.altRetries = time.Time{}, time.Time{}, 0
	h.pathChangedAt = h.now()
}

// choose picks the relay a slot should dial from its candidates, in the
// list's own order.
//
//   - an unmarked candidate with room, the first one. This is the whole point
//     of the ordered list: the operator's own relay first while it answers;
//   - failing that, a RECOVERY CHECK: the candidate with the oldest mark
//     whose next check is due and whose claim has lapsed. The check is
//     claimed for [relayProbeClaim] and its backoff moved on, so the other
//     slots keep away and the interval grows while the relay stays dead;
//   - failing that, nothing — every candidate is marked and none is due. The
//     caller waits for its own redial backoff rather than spending an attempt
//     on a relay that is known not to work.
//
// hasRoom answers whether the slot's identity may hold one more allocation on
// that relay (its quota). A relay with no room is skipped without being
// marked: a full quota is not a fault.
//
// tried is the relays THIS dial has already spent an attempt on, and they are
// skipped whatever their standing. Without it a second attempt would hand
// back the first attempt's relay whenever that attempt left no mark — which
// is the common case, because an un-witnessed timeout marks nothing — and the
// dial would spend its whole budget asking the same dead relay twice instead
// of exploring the alternate it exists to explore.
func (h *relayHealth) choose(cands []TURNRelay, hasRoom func(TURNRelay) bool, tried map[string]bool) (TURNRelay, bool) {
	for _, c := range cands {
		if c.Addr == "" || tried[c.Addr] || h.marked(c.Addr) {
			continue
		}
		if hasRoom != nil && !hasRoom(c) {
			continue
		}
		return c, true
	}
	return h.recoveryCheck(cands, hasRoom, tried)
}

// recoveryCheck hands out one re-try of a marked candidate: the oldest mark
// that is due and unclaimed, with room on the slot's identity.
func (h *relayHealth) recoveryCheck(cands []TURNRelay, hasRoom func(TURNRelay) bool, tried map[string]bool) (TURNRelay, bool) {
	now := h.now()
	due := make([]TURNRelay, 0, len(cands))
	for _, c := range cands {
		m := h.marks[c.Addr]
		if m == nil || tried[c.Addr] || now.Before(m.next) || now.Before(m.claimed) {
			continue
		}
		if hasRoom != nil && !hasRoom(c) {
			continue
		}
		due = append(due, c)
	}
	if len(due) == 0 {
		return TURNRelay{}, false
	}
	// The oldest mark first: a relay that has been out longest is the one
	// most likely to have been mended, and this ordering keeps the checks
	// taking turns instead of hammering whichever entry happens to be first.
	sort.SliceStable(due, func(i, j int) bool {
		return h.marks[due[i].Addr].since.Before(h.marks[due[j].Addr].since)
	})
	pick := due[0]
	m := h.marks[pick.Addr]
	m.claimed = now.Add(relayProbeClaim)
	m.next = now.Add(probeBackoff(m.retries))
	m.retries++
	return pick, true
}

// markedAddrs is the marked relays among cands, for the log line that says
// why a slot has nowhere to go.
func (h *relayHealth) markedAddrs(cands []TURNRelay) []string {
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		if h.marked(c.Addr) {
			out = append(out, c.Addr)
		}
	}
	return out
}

// marksHeld is how many relays are marked, for the pool's status line.
func (h *relayHealth) marksHeld() int { return len(h.marks) }
