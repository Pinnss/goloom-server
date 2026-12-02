package wgclient

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pion/stun/v3"

	"github.com/Pinnss/goloom-server/internal/relay/vkturnsrtp"
)

// srtpHandshakeTimeout bounds one TURN allocate plus its DTLS-SRTP handshake.
const srtpHandshakeTimeout = 15 * time.Second

// ErrTURNQuota reports that VK refused an allocation because the credential is
// already at its limit — STUN error 486, "Allocation Quota Reached". Measured
// against VK in October 2026 the ceiling is 20 concurrent allocations per
// credential: asking for 50 yields 20 up and 30 refused.
//
// It is worth a distinct error because retrying is pointless: the quota cannot
// free up while our own allocations hold it, so every retry is a request VK
// answers 486 — and VK throttles a credential that asks too often, which would
// cost us the allocations we DO have.
var ErrTURNQuota = errors.New("TURN allocation quota reached")

// ErrTURNCredentialExpired reports that the identity behind a slot is past the
// expiry baked into its own username. VK issues credentials good for about
// eight hours (measured: 7.7-8.0 h across four captures), and pion refreshes
// each allocation with the SAME credential — so when one expires its
// allocations die and nothing the client does will bring them back.
//
// It is worth its own error because the retry is futile in a different way from
// a quota refusal: no amount of waiting helps, only a fresh VK authentication.
// Without it the watchdog rebuilds the slot every redialBackoff forever,
// hammering VK with requests that cannot succeed.
var ErrTURNCredentialExpired = errors.New("TURN credential expired")

// quotaErr wraps err with ErrTURNQuota when the answer says the quota is
// reached.
//
// The TYPED answer decides it: pion returns a *stun.TurnError carrying the
// numeric code, and a coded answer that is not 486 is not a quota refusal.
//
// Matching the bare number in the TEXT is gone, and must not come back. "486"
// is three digits that occur in addresses — a relay on port 4860, which an
// operator naming their own relay may well choose, or any host whose name or
// address contains them — and pion embeds the address in the errors it
// returns for an ordinary dial failure. Every timeout to such a relay came
// back as a quota refusal, which stops the failover dead (noteRelayFailure
// reads a quota as "another relay cannot help") and parks the slot for ten
// minutes. The reason PHRASE is still matched behind the typed check, since
// it cannot occur in an address and costs nothing to keep as a fallback.
func quotaErr(err error) error {
	if err == nil {
		return nil
	}
	var te *stun.TurnError
	if errors.As(err, &te) {
		if te.ErrorCodeAttr.Code == stun.CodeAllocQuotaReached {
			return fmt.Errorf("%w: %v", ErrTURNQuota, err)
		}
		return err
	}
	msg := err.Error()
	if strings.Contains(msg, "Allocation Quota Reached") || mentionsSTUNCode(msg, "486") {
		return fmt.Errorf("%w: %v", ErrTURNQuota, err)
	}
	return err
}

// mentionsSTUNCode reports whether msg names code as a STUN error code — the
// digits preceded by "error " and not running on into a longer number, which
// is how pion spells one ("... (error 486: Allocation Quota Reached)",
// "stun error 486").
//
// The delimiting is the whole point. Matching the bare digits anywhere in the
// message read a relay address as an error code: a dial failure to a relay on
// port 4860 carries "4860" and came back as a quota refusal, which stops the
// failover and parks the slot for ten minutes.
func mentionsSTUNCode(msg, code string) bool {
	const prefix = "error "
	for i := 0; ; {
		j := strings.Index(msg[i:], prefix+code)
		if j < 0 {
			return false
		}
		end := i + j + len(prefix) + len(code)
		if end >= len(msg) || msg[end] < '0' || msg[end] > '9' {
			return true
		}
		i = end
	}
}

// SRTPPool owns the TURN allocations behind an [SRTPBind]'s slots and can
// rebuild any one of them on demand.
//
// It exists because a dead allocation used to stay dead: the bind's watchdog
// killed the conn, dropped it from the round-robin, and nothing ever replaced
// it. Allocations die for ordinary reasons — the phone sleeps, a NAT mapping
// expires, VK resets a relay, the server is redeployed — so over hours the pool
// shrank towards zero while the UI still reported a healthy tunnel. Wiring
// Pool.Redial into SRTPBind.Redial lets the watchdog heal instead of only
// diagnose.
type SRTPPool struct {
	// groupID ties every conn in this pool together for the server, which then
	// feeds them all from ONE socket to WireGuard and spreads the downlink
	// across them. Without it the kernel roams the peer endpoint to whichever
	// allocation spoke last, so the whole downlink rides a single one at VK's
	// ~247 KiB/s per-allocation budget. See internal/relay/vkturnsrtp/group.go.
	groupID [16]byte

	identities []TURNIdentity
	plan       []slotPlan // one per slot, fixed at construction
	peerAddr   string
	logger     *log.Logger

	mu     sync.Mutex
	allocs []*TURNAllocation // one per slot; nil once closed
	closed bool

	// health is which relays would not carry our peer, so a slot stops
	// spending its redials on one that has already refused (relayhealth.go).
	health *relayHealth

	// live counts the allocations each identity holds on each relay, keyed by
	// [liveKey]. VK's quota is per credential per relay, so a failover that
	// moved slots onto one relay without counting would walk the identity
	// into 486 — and a self-hosted relay with quota 0 must be allowed past
	// that ceiling, which only a real count can tell apart from a guess.
	live map[string]int

	// relayOf records which relay each slot's live allocation sits on, so the
	// count above can be given back when the slot is replaced or closed.
	relayOf []TURNRelay
}

// liveKey names one (identity, relay) pair for the allocation count.
func liveKey(identity int, addr string) string {
	return strconv.Itoa(identity) + "|" + addr
}

// TURNIdentity is one VK anonymous identity: the TURN credential it was issued
// and the relays that credential may allocate on.
//
// The pool takes several because VK's quota is per credential, not per client —
// see [TURNAllocationsPerRelay]. Each identity costs the user one pass through
// the captcha, so they are scarce and the pool must make the most of each.
type TURNIdentity struct {
	Creds TURNCreds

	// Endpoints is the plain "host:port" form: the relays VK named for this
	// credential, each taken with VK's own defaults.
	Endpoints []string

	// Relays, when set, wins over Endpoints and carries the ordered list with
	// its per-relay annotations — an operator's own relay first, its quota and
	// pace, VK's as the fallback (see turnrelays.go). It is what an override
	// expanded against THIS credential's addresses produces.
	Relays []TURNRelay
}

// relayList is the identity's relays as the pool works with them: the
// annotated list when there is one, else its plain addresses taken as VK's.
func (id TURNIdentity) relayList() []TURNRelay {
	if len(id.Relays) > 0 {
		return id.Relays
	}
	return vkRelays(id.Endpoints)
}

// TURNAllocationsPerRelay is how many concurrent allocations VK grants one
// credential on one relay. Measured against the live service on 2026-10-03:
// with the two relays VK hands out, one identity tops out at 20 allocations and
// every request past that is answered 486. Throughput is linear up to the wall
// at ~1.85 Mbit/s per allocation, so the only way past 37 Mbit/s is more
// identities.
const TURNAllocationsPerRelay = 10

// IdentitiesNeeded is how many VK identities it takes to carry want
// allocations, given how many relays each identity may allocate on. It lives
// beside [TURNAllocationsPerRelay] so the quota is reasoned about in one place.
func IdentitiesNeeded(want, relays int) int {
	per := relays * TURNAllocationsPerRelay
	if per <= 0 || want <= 0 {
		return 1
	}
	if n := (want + per - 1) / per; n > 1 {
		return n
	}
	return 1
}

// TURNUserID returns the VK user a credential belongs to, and when the
// credential expires.
//
// VK issues standard TURN REST long-term credentials: the username is
// "<unix expiry>:<vk user id>" and the password is an HMAC over it. Both halves
// matter to us. The quota that caps the tunnel is keyed on the user, so two
// identities that decode to the SAME user share one quota and the second buys
// nothing. And the expiry is hours out, not minutes, so a credential can be
// reused across reconnects for far longer than any TTL we would guess.
//
// ok is false when the username is not in that form, in which case the caller
// must fall back to its own conservative policy rather than trusting a zero.
func TURNUserID(username string) (user string, expires time.Time, ok bool) {
	head, tail, found := strings.Cut(username, ":")
	if !found || head == "" || tail == "" {
		return "", time.Time{}, false
	}
	secs, err := strconv.ParseInt(head, 10, 64)
	if err != nil || secs <= 0 {
		return "", time.Time{}, false
	}
	return tail, time.Unix(secs, 0), true
}

// EarliestExpiry is when the first of these identities goes dead, i.e. when the
// tunnel starts losing allocations it cannot rebuild. Identities minted minutes
// apart expire minutes apart, so the pool narrows in steps rather than stopping
// at once — the first one going is the moment worth warning about.
//
// The zero time means no identity carried a readable expiry.
func EarliestExpiry(identities []TURNIdentity) time.Time {
	var first time.Time
	for _, id := range identities {
		_, exp, ok := TURNUserID(id.Creds.Username)
		if !ok {
			continue
		}
		if first.IsZero() || exp.Before(first) {
			first = exp
		}
	}
	return first
}

// slotPlan fixes which identity a slot belongs to, and the relays it may be
// dialled on, in preference order.
//
// The IDENTITY is decided once, at construction, because [SRTPPool.Redial]
// must rebuild slot i on the SAME credential: moving it would land on one
// that is already at its quota and the slot would never come back.
//
// The RELAY is not. It used to be — one address, pinned for the slot's whole
// life — and that was the defect behind the Android client's VK inbound: a
// relay that would not carry our peer took every slot pinned to it down with
// it, for good, while the other relay sat there with quota to spare. Each slot
// now carries the identity's whole list, rotated so that its own share of the
// round-robin comes first: the spread across relays is kept, and a slot whose
// first choice is marked takes the next one instead of dying on it.
type slotPlan struct {
	identity int
	relays   []TURNRelay
}

// preferred is the relay this slot takes while nothing is wrong with it.
func (sp slotPlan) preferred() string {
	if len(sp.relays) == 0 {
		return ""
	}
	return sp.relays[0].Addr
}

// identityCapacity is how many allocations one identity can carry across its
// relays: each relay's own limit, summed — or, where any relay has no limit at
// all (a self-hosted one, quota 0), as many as were asked for.
func identityCapacity(relays []TURNRelay, want int) int {
	total := 0
	for _, r := range relays {
		limit, limited := r.AllocationLimit()
		if !limited {
			return want
		}
		total += limit
	}
	if total > want {
		return want
	}
	return total
}

// rotated is relays starting at index start, wrapping — a fresh slice, so one
// slot's candidate order can never be read through another's.
func rotated(relays []TURNRelay, start int) []TURNRelay {
	out := make([]TURNRelay, 0, len(relays))
	for i := range relays {
		out = append(out, relays[(start+i)%len(relays)])
	}
	return out
}

// planSlots lays n slots out over the identities, filling each identity to its
// capacity before moving on and round-robining relays inside it. Returns the
// plan, which is shorter than n when the identities cannot carry that many.
func planSlots(identities []TURNIdentity, n int) []slotPlan {
	plan := make([]slotPlan, 0, n)
	for id := range identities {
		relays := identities[id].relayList()
		if len(relays) == 0 {
			continue
		}
		capacity := identityCapacity(relays, n)
		for k := 0; k < capacity && len(plan) < n; k++ {
			plan = append(plan, slotPlan{identity: id, relays: rotated(relays, k%len(relays))})
		}
		if len(plan) >= n {
			break
		}
	}
	return plan
}

// NewSRTPPool allocates n slots, round-robining over endpoints. It returns the
// pool and a slice of EXACTLY n conns, nil where a slot failed, so slot indices
// line up with the bind's — a redial for index i must rebuild the same
// allocation the bind thinks lives at i, and a compacted slice would silently
// shift them and tear down a healthy one. It errors only when NOT A SINGLE slot
// came up; partial success is normal and the bind's watchdog fills the nil gaps.
func NewSRTPPool(ctx context.Context, identities []TURNIdentity, peerAddr string, n int, lg *log.Logger) (*SRTPPool, []net.Conn, error) {
	if len(identities) == 0 {
		return nil, nil, fmt.Errorf("srtp pool: no TURN identities")
	}
	if n <= 0 {
		return nil, nil, fmt.Errorf("srtp pool: n must be positive, got %d", n)
	}
	plan := planSlots(identities, n)
	if len(plan) == 0 {
		return nil, nil, fmt.Errorf("srtp pool: no TURN endpoints across %d identities", len(identities))
	}
	p := &SRTPPool{
		identities: identities,
		plan:       plan,
		peerAddr:   peerAddr,
		logger:     lg,
		allocs:     make([]*TURNAllocation, len(plan)),
		health:     newRelayHealth(),
		live:       map[string]int{},
		relayOf:    make([]TURNRelay, len(plan)),
	}
	if _, err := rand.Read(p.groupID[:]); err != nil {
		return nil, nil, fmt.Errorf("srtp pool: group id: %w", err)
	}
	if len(plan) < n {
		p.logf("srtp pool: %d identities carry %d of the %d allocations asked for "+
			"(VK allows %d per relay per credential)", len(identities), len(plan), n, TURNAllocationsPerRelay)
	}
	p.logf("srtp pool: relay list %s", FormatTURNRelays(identities[0].relayList()))

	conns := make([]net.Conn, len(plan))
	up := 0
	// quotaHit marks an identity VK has refused: the rest of ITS slots would get
	// the same 486, so they are skipped. Skipping the whole fill instead — which
	// is what a single-identity pool did — would strand every later identity's
	// slots behind the first one's exhausted quota.
	quotaHit := make([]bool, len(identities))
	for i := range plan {
		if quotaHit[plan[i].identity] {
			continue
		}
		c, err := p.dial(ctx, i)
		if err != nil {
			p.logf("srtp pool: slot %d/%d (identity %d): %v", i+1, len(plan), plan[i].identity, err)
			if errors.Is(err, ErrTURNQuota) {
				quotaHit[plan[i].identity] = true
				p.logf("srtp pool: identity %d is at its VK quota — skipping its remaining slots",
					plan[i].identity)
			}
			continue
		}
		conns[i] = c
		up++
	}
	if up == 0 {
		p.Close()
		return nil, nil, fmt.Errorf("srtp pool: every TURN allocate / DTLS handshake failed")
	}
	p.logf("srtp pool: %d/%d allocations up across %d identities (group %x)",
		up, len(plan), len(identities), p.groupID[:4])
	return p, conns, nil
}

// GroupHello is the hello every conn in this pool announces, for
// [SRTPBind.GroupHello] to repeat.
func (p *SRTPPool) GroupHello() []byte { return vkturnsrtp.GroupHello(p.groupID) }

// maxRelayAttempts is how many relays one dial may try before giving the slot
// back to its redial backoff.
//
// Two, not the whole candidate list: ONE alternate is explored per dial, which
// is the rule anton48 settled on for the same problem. A slot that marched
// through every relay would spend [relayAttemptBudget] on each while the
// goloom server might simply be down, and twenty slots doing that at once is a
// connect that looks hung. One alternate finds the working relay when there is
// one, and the slot's own backoff carries the search on when there is not.
const maxRelayAttempts = 2

// relayAttemptBudget bounds ONE relay attempt: its allocate and its
// DTLS-SRTP handshake.
const relayAttemptBudget = srtpHandshakeTimeout

// Redial rebuilds one slot. Suitable as [SRTPBind.Redial]. The context lets a
// teardown abort a dial in progress — a TURN allocate plus DTLS handshake can
// take the better part of 20 s, and Close used to wait it out.
func (p *SRTPPool) Redial(ctx context.Context, idx int) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, maxRelayAttempts*relayAttemptBudget)
	defer cancel()
	return p.dial(dialCtx, idx)
}

// NotePathChange tells the pool the network underneath it has changed, so what
// was learned about these relays no longer applies: every mark is dropped and
// the next dial starts from the operator's own order again. The Android side
// calls it on a network revalidation; without it a relay marked on Wi-Fi would
// stay out of use on LTE, where it may be perfectly reachable.
func (p *SRTPPool) NotePathChange() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.health == nil {
		return
	}
	if n := p.health.marksHeld(); n > 0 {
		p.logf("srtp pool: the path changed — %d relay mark(s) dropped; the list is taken from the top again", n)
	}
	p.health.pathChanged()
}

// dial establishes slot idx, replacing whatever allocation it held.
//
// It tries up to [maxRelayAttempts] of the slot's candidate relays. What moves
// it on to the next one is a verdict on the RELAY — the relay refusing the
// permission for our peer, or a handshake that timed out while another relay
// was carrying one. Anything else (the quota, an expired credential, a closed
// pool, the context) stops the dial, because trying another address could not
// help.
func (p *SRTPPool) dial(ctx context.Context, idx int) (net.Conn, error) {
	var lastErr error
	// tried bounds this dial to one attempt per relay: the point of a second
	// attempt is the ALTERNATE, and an un-witnessed timeout leaves no mark to
	// steer it away from the relay that just failed.
	tried := map[string]bool{}
	for attempt := 0; attempt < maxRelayAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, err
		}
		relay, creds, identity, peerAddr, err := p.pickRelay(idx, tried)
		if err != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, err
		}
		tried[relay.Addr] = true
		started := time.Now()
		conn, err := p.dialRelay(ctx, idx, identity, relay, creds, peerAddr, started)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if !p.noteRelayFailure(idx, identity, relay, started, err) {
			return nil, lastErr
		}
	}
	return nil, lastErr
}

// pickRelay chooses the relay for the next attempt on slot idx, together with
// the identity's credential: the first candidate that is neither marked nor at
// its quota, else a due recovery check, else an error saying there is nowhere
// to go (relayhealth.go).
func (p *SRTPPool) pickRelay(idx int, tried map[string]bool) (TURNRelay, TURNCreds, int, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return TURNRelay{}, TURNCreds{}, 0, "", net.ErrClosed
	}
	if idx < 0 || idx >= len(p.allocs) {
		return TURNRelay{}, TURNCreds{}, 0, "", fmt.Errorf("srtp pool: slot %d out of range", idx)
	}
	sp := p.plan[idx]
	creds := p.identities[sp.identity].Creds

	// Refuse before asking VK: the credential carries its own expiry, so a
	// dead one is knowable without a round trip.
	if _, exp, ok := TURNUserID(creds.Username); ok && !time.Now().Before(exp) {
		return TURNRelay{}, TURNCreds{}, 0, "", fmt.Errorf("%w: identity %d expired at %s",
			ErrTURNCredentialExpired, sp.identity, exp.UTC().Format(time.RFC3339))
	}

	relay, ok := p.health.choose(sp.relays, func(r TURNRelay) bool {
		return p.roomOnLocked(idx, sp.identity, r)
	}, tried)
	if !ok {
		return TURNRelay{}, TURNCreds{}, 0, "", fmt.Errorf(
			"srtp pool: slot %d has no relay left to try — every candidate (%s) is marked, full, or already tried on this dial",
			idx, strings.Join(TURNRelayAddrs(sp.relays), ", "))
	}
	return relay, creds, sp.identity, p.peerAddr, nil
}

// roomOnLocked reports whether slot idx may hold one more allocation on r.
// A relay whose entry named quota 0 has no ceiling at all — that is the point
// of pointing the list at a relay of one's own.
//
// The slot's OWN current seat on r does not count against it. A full pool is
// the normal case — twenty slots over two relays at ten each is exactly
// full — and the seat is only given back once the REPLACEMENT is up, so
// counting it would mean a slot that died could never be rebuilt: every
// candidate would look full, the dial would return "no relay left to try"
// without sending a packet, and it would do so on every redial for the life
// of the tunnel. Whether the old allocation is really still holding a seat on
// VK's side is VK's to answer, with a 486 ([ErrTURNQuota]) that the bind
// already backs off from; this count is only here to stop NEW slots piling
// onto one relay.
func (p *SRTPPool) roomOnLocked(idx, identity int, r TURNRelay) bool {
	limit, limited := r.AllocationLimit()
	if !limited {
		return true
	}
	held := p.live[liveKey(identity, r.Addr)]
	if idx >= 0 && idx < len(p.relayOf) && p.relayOf[idx].Addr == r.Addr {
		held--
	}
	return held < limit
}

// dialRelay runs one attempt: allocate on relay, handshake through it, and on
// success install it as slot idx's allocation and announce the group.
func (p *SRTPPool) dialRelay(ctx context.Context, idx, identity int, relay TURNRelay, creds TURNCreds, peerAddr string, started time.Time) (net.Conn, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, relayAttemptBudget)
	defer cancel()

	alloc, err := AllocateTURN(attemptCtx, relay.Addr, peerAddr, creds)
	if err != nil {
		// quotaErr reads the RAW answer; the address is added outside it, so
		// no digits of a relay address can ever be read as an error code.
		return nil, fmt.Errorf("TURN allocate via %s: %w", relay.Addr, quotaErr(err))
	}
	conn, err := vkturnsrtp.Client(attemptCtx, alloc.Relay(), alloc.PeerAddr())
	if err != nil {
		alloc.Close()
		return nil, fmt.Errorf("DTLS-SRTP handshake via %s: %w", relay.Addr, err)
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		alloc.Close()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	old, oldRelay := p.allocs[idx], p.relayOf[idx]
	p.allocs[idx], p.relayOf[idx] = alloc, relay
	// The allocation this slot used to hold is gone with the replacement, so
	// its seat on the old relay is given back before the new one is counted.
	if oldRelay.Addr != "" {
		p.releaseLocked(identity, oldRelay)
	}
	p.live[liveKey(identity, relay.Addr)]++
	// The server answered through this relay: a mark on it — this attempt was
	// its recovery check — is cleared, and the fact stands as the witness a
	// later timeout on another relay is judged by.
	// Dated by the attempt, not by its arrival: a handshake that set out on
	// the old path and lands after a path change says nothing about the
	// network we are on now, and the health drops it on that date.
	cleared := p.health.notePeerUp(relay.Addr, started)
	p.mu.Unlock()
	if old != nil {
		old.Close()
	}
	if cleared {
		p.logf("srtp pool: relay %s carried the peer again — its mark is cleared and it is back in the list", relay.Addr)
	}

	// Announce the group before any WireGuard traffic, and again on every
	// replacement conn, so a rebuilt slot rejoins the same shared socket
	// instead of splitting the peer endpoint off on its own. The relay's pace,
	// where its entry names one, is declared right behind it.
	if err := conn.SetWriteDeadline(time.Now().Add(srtpHandshakeTimeout)); err == nil {
		if _, err := conn.Write(vkturnsrtp.GroupHello(p.groupID)); err != nil {
			p.logf("srtp pool: slot %d group hello: %v", idx, err)
		}
		if relay.HasPace {
			if _, err := conn.Write(vkturnsrtp.GroupPace(relay.PaceKiB)); err != nil {
				p.logf("srtp pool: slot %d pace declaration: %v", idx, err)
			}
		}
		_ = conn.SetWriteDeadline(time.Time{})
	}
	pace := ""
	if relay.HasPace {
		pace = fmt.Sprintf(", pace %d KiB/s declared", relay.PaceKiB)
	}
	p.logf("srtp pool: slot %d up via %s (identity %d, group %x%s)",
		idx, relay.Addr, identity, p.groupID[:4], pace)
	return conn, nil
}

// releaseLocked gives back one allocation's seat on a relay.
func (p *SRTPPool) releaseLocked(identity int, r TURNRelay) {
	key := liveKey(identity, r.Addr)
	if n := p.live[key]; n > 1 {
		p.live[key] = n - 1
	} else {
		delete(p.live, key)
	}
}

// noteRelayFailure records what a failed attempt says about the relay, and
// reports whether the dial should try ANOTHER relay.
//
// Peer-refusal and a corroborated handshake timeout are verdicts on the relay,
// so the slot moves on. A quota refusal, an expired credential, a closed pool
// or a cancelled context are not, so it does not: another address would meet
// the same answer.
func (p *SRTPPool) noteRelayFailure(idx, identity int, relay TURNRelay, started time.Time, err error) bool {
	if errors.Is(err, net.ErrClosed) || errors.Is(err, ErrTURNQuota) || errors.Is(err, ErrTURNCredentialExpired) {
		return false
	}
	if errors.Is(err, context.Canceled) {
		// A teardown, not a relay: the bind cancelled this dial. Saying
		// "trying another relay" here and then returning on the next
		// iteration's context check only put a misleading line in the log.
		return false
	}
	refused := IsPeerRefused(err)

	// Everything else that reaches here is a relay that did not carry our
	// peer: it never answered the allocate, or it allocated and the handshake
	// timed out. Both are judged by the same witness rule, so a relay that
	// has gone SILENT is marked too — that is how a self-hosted relay usually
	// dies, and it is the case the ordered list exists to survive.
	p.mu.Lock()
	var marked bool
	if refused {
		marked = p.health.markPeerRefused(relay.Addr, started)
	} else {
		marked = p.health.markPeerFailed(relay.Addr, started)
	}
	left := len(p.health.markedAddrs(p.plan[idx].relays))
	total := len(p.plan[idx].relays)
	p.mu.Unlock()

	switch {
	case marked && refused:
		p.logf("srtp pool: slot %d: relay %s REFUSED the permission for our peer — marked at once "+
			"(its own answer needs no witness); new attempts go elsewhere, recovery checks apart", idx, relay.Addr)
	case marked:
		p.logf("srtp pool: slot %d: relay %s failed to carry the peer while another relay did — "+
			"marked; new attempts go elsewhere (%v)", idx, relay.Addr, err)
	case refused:
		p.logf("srtp pool: slot %d: relay %s refused the permission for our peer again — its mark stands", idx, relay.Addr)
	default:
		p.logf("srtp pool: slot %d: %v — no other relay has carried the peer, so nothing is marked "+
			"(the server may be down)", idx, err)
	}
	if left >= total {
		p.logf("srtp pool: slot %d: all %d candidate relay(s) are marked — waiting for a recovery check", idx, total)
		return false
	}
	if marked || refused {
		// Something IS known to be wrong with that relay, so moving to the
		// next candidate is ordinary routing rather than a guess: no budget
		// to ask for.
		return true
	}
	return p.claimAlt(idx)
}

// claimAlt asks the pool for the right to spend one more attempt exploring
// another relay when nothing was marked. See [relayHealth.claimSpeculativeAlt]
// for why this is rationed across the pool rather than taken per slot.
func (p *SRTPPool) claimAlt(idx int) bool {
	p.mu.Lock()
	if p.closed || p.health == nil {
		p.mu.Unlock()
		return false
	}
	ok := p.health.claimSpeculativeAlt()
	p.mu.Unlock()
	if ok {
		p.logf("srtp pool: slot %d: nothing is known to be wrong with that relay — "+
			"spending the pool's one exploratory attempt on another", idx)
	}
	return ok
}

// Close releases every allocation. The conns themselves belong to the
// SRTPBind, which closes them on its own Close.
func (p *SRTPPool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	allocs := p.allocs
	p.allocs = nil
	p.relayOf = nil
	p.live = map[string]int{}
	p.mu.Unlock()
	for _, a := range allocs {
		if a != nil {
			a.Close()
		}
	}
}

func (p *SRTPPool) logf(format string, args ...any) {
	if p.logger != nil {
		p.logger.Printf(format, args...)
	}
}
