package wgclient

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/pion/stun/v3"
)

// The list is the operator's order, and the order is the whole point: the
// relay they run themselves first, VK's as the fallback behind it.
func TestParseTURNServersKeepsOrderAndAnnotations(t *testing.T) {
	got, err := ParseTURNServers("my.relay.example:3478:0:0, $vkurls, 203.0.113.5:19302:25")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("parsed %d entries, want 3 (%v)", len(got), got)
	}
	if got[0].Addr != "my.relay.example:3478" {
		t.Errorf("entry 0 is %q, want the operator's own relay first", got[0].Addr)
	}
	if limit, limited := got[0].AllocationLimit(); limited {
		t.Errorf("quota 0 must mean NO limit, got %d", limit)
	}
	if !got[0].HasPace || got[0].PaceKiB != 0 {
		t.Errorf("pace 0 must be recorded as a declared no-pacer, got HasPace=%v pace=%d",
			got[0].HasPace, got[0].PaceKiB)
	}
	if !got[1].VK {
		t.Errorf("entry 1 is %+v, want the $vkurls placeholder in its own place", got[1])
	}
	if limit, limited := got[2].AllocationLimit(); !limited || limit != 25 {
		t.Errorf("entry 2 limit is (%d, %v), want (25, true)", limit, limited)
	}
	if got[2].HasPace {
		t.Error("entry 2 named no pace, so none must be declared to the server")
	}
}

// An un-annotated address is one of VK's, so it takes VK's measured ceiling.
// Reading it as unlimited would walk the identity into 486 on every dial.
func TestParseTURNServersUnannotatedTakesVKQuota(t *testing.T) {
	got, err := ParseTURNServers("203.0.113.9:3478")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	limit, limited := got[0].AllocationLimit()
	if !limited || limit != TURNAllocationsPerRelay {
		t.Errorf("limit is (%d, %v), want (%d, true)", limit, limited, TURNAllocationsPerRelay)
	}
}

// A malformed entry is reported, never guessed at: a silent reading could put
// a limit on a relay the operator declared unlimited.
func TestParseTURNServersRefusesMalformed(t *testing.T) {
	for _, raw := range []string{
		"no-port",
		"host:0",
		"host:70000",
		"host:3478:-1",
		"host:3478:10:70000", // a pace past the field, NOT re-read as a quota
		"host:3478:x",
		":3478",
	} {
		_, err := ParseTURNServers(raw)
		if err == nil {
			t.Errorf("%q was accepted, want an error naming the entry", raw)
			continue
		}
		var listErr *TURNRelayListError
		if !errors.As(err, &listErr) {
			t.Errorf("%q gave %v, want a *TURNRelayListError", raw, err)
		}
	}
}

// An IPv6 literal keeps its own colons; only the trailing numeric fields are
// annotations.
func TestParseTURNServersHandlesIPv6(t *testing.T) {
	got, err := ParseTURNServers("[2001:db8::1]:3478:0:500")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got[0].Addr != "[2001:db8::1]:3478" {
		t.Errorf("addr is %q, want the bracketed literal with its port", got[0].Addr)
	}
	if !got[0].HasPace || got[0].PaceKiB != 500 {
		t.Errorf("pace is (%d, %v), want (500, true)", got[0].PaceKiB, got[0].HasPace)
	}
}

// The first spelling of an address wins, because it is the preferred one.
func TestParseTURNServersDedupesKeepingTheFirst(t *testing.T) {
	got, err := ParseTURNServers("h:3478:0,h:3478:9,$vkurls,$vkurls")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("parsed %d entries, want 2 (%v)", len(got), got)
	}
	if _, limited := got[0].AllocationLimit(); limited {
		t.Error("the second spelling overrode the first entry's quota")
	}
}

// An empty field is no override at all: the credential's own VK relays.
func TestExpandTURNRelaysWithoutOverrideIsVKsOwn(t *testing.T) {
	got := ExpandTURNRelays(nil, []string{"r1:3478", "r2:3478"})
	if len(got) != 2 || got[0].Addr != "r1:3478" || got[1].Addr != "r2:3478" {
		t.Fatalf("expanded to %v, want VK's own two relays", TURNRelayAddrs(got))
	}
}

// $vkurls stands for VK's relays IN ITS PLACE, so "mine first, VK behind" is
// expressible — which is the whole reason the word exists.
func TestExpandTURNRelaysSubstitutesInPlace(t *testing.T) {
	list, err := ParseTURNServers("mine:3478:0:0,$vkurls")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := ExpandTURNRelays(list, []string{"vk1:3478", "vk2:3478"})
	want := []string{"mine:3478", "vk1:3478", "vk2:3478"}
	if len(got) != len(want) {
		t.Fatalf("expanded to %v, want %v", TURNRelayAddrs(got), want)
	}
	for i := range want {
		if got[i].Addr != want[i] {
			t.Errorf("position %d is %q, want %q", i, got[i].Addr, want[i])
		}
	}
	if _, limited := got[0].AllocationLimit(); limited {
		t.Error("the operator's own relay lost its unlimited quota through expansion")
	}
	if _, limited := got[1].AllocationLimit(); !limited {
		t.Error("a VK relay came out of expansion without VK's quota")
	}
}

// A fixed override must stand on its own: VK naming no UDP relay on this join
// is not a reason to abandon a relay the operator runs.
func TestExpandTURNRelaysSurvivesWithoutVKRelays(t *testing.T) {
	list, _ := ParseTURNServers("mine:3478:0,$vkurls")
	got := ExpandTURNRelays(list, nil)
	if len(got) != 1 || got[0].Addr != "mine:3478" {
		t.Fatalf("expanded to %v, want the fixed entry alone", TURNRelayAddrs(got))
	}
}

// ─── peer refusal ─────────────────────────────────────────────────────────

func permErr(code stun.ErrorCode) error {
	return &stun.TurnError{
		StunMessageType: stun.NewType(stun.MethodCreatePermission, stun.ClassErrorResponse),
		ErrorCodeAttr:   stun.ErrorCodeAttribute{Code: code},
	}
}

// 403 on the permission is the relay's policy on our peer — a verdict on the
// relay. The other codes are not, and reading them as one would park a
// perfectly good relay for half an hour over a changed NAT mapping or a
// credential that merely needs re-minting.
func TestIsPeerRefusedIsNarrow(t *testing.T) {
	if !IsPeerRefused(permErr(stun.CodeForbidden)) {
		t.Error("403 Forbidden on CreatePermission must read as a peer refusal")
	}
	for _, code := range []stun.ErrorCode{
		stun.CodeBadRequest,        // 400 — no allocation for this 5-tuple
		stun.CodeAllocMismatch,     // 437 — a changed mapping
		stun.CodeUnauthorized,      // 401 — the credential's business
		stun.CodeStaleNonce,        // 438 — likewise
		stun.CodeAllocQuotaReached, // 486 — the identity at its ceiling
	} {
		if IsPeerRefused(permErr(code)) {
			t.Errorf("error %d must NOT read as a peer refusal", code)
		}
	}
	if IsPeerRefused(nil) {
		t.Error("no error is no refusal")
	}
	if IsPeerRefused(errors.New("TURN allocate: i/o timeout")) {
		t.Error("an unrelated failure must not read as a peer refusal")
	}
}

// pion answers with bare text when the error response carries no ERROR-CODE
// attribute — its own permission handler turning the peer down. Our own
// fmt.Errorf wraps it on the way up, so the match has to survive wrapping.
func TestIsPeerRefusedReadsTheUncodedAnswer(t *testing.T) {
	wrapped := fmt.Errorf("TURN allocate via r1:3478: %w", errors.New(permissionErrorResponse))
	if !IsPeerRefused(wrapped) {
		t.Error("an uncoded CreatePermission error response must read as a refusal")
	}
	// The same text carrying a code is judged by the code, not swept in.
	if IsPeerRefused(fmt.Errorf("%s (error 437: Allocation Mismatch)", permissionErrorResponse)) {
		t.Error("437 arriving as text must still not read as a refusal")
	}
	if !IsPeerRefused(fmt.Errorf("%s (error 403: Forbidden)", permissionErrorResponse)) {
		t.Error("403 arriving as text must read as a refusal")
	}
}

// ─── relay health ─────────────────────────────────────────────────────────

func fixedClock(t0 time.Time) (*relayHealth, *time.Time) {
	now := t0
	h := newRelayHealth()
	h.now = func() time.Time { return now }
	return h, &now
}

// The relay's own refusal needs no witness: nobody but the relay decides
// whether it will forward to our peer.
func TestMarkPeerRefusedNeedsNoWitness(t *testing.T) {
	h, now := fixedClock(time.Now())
	if !h.markPeerRefused("r1:3478", *now) {
		t.Fatal("a refusal must mark the relay at once")
	}
	if !h.marked("r1:3478") {
		t.Error("the relay is not marked after its own refusal")
	}
	// A repeat says nothing new and must not push the recovery schedule out.
	if h.markPeerRefused("r1:3478", *now) {
		t.Error("a second refusal re-marked an already marked relay")
	}
}

// A handshake timeout alone proves nothing: a goloom server that is down
// looks exactly like this on every relay, and marking them all would leave
// the tunnel with nowhere to go.
func TestMarkPeerFailedNeedsAnotherRelayCarryingThePeer(t *testing.T) {
	h, now := fixedClock(time.Now())
	start := *now
	*now = now.Add(15 * time.Second)
	if h.markPeerFailed("r1:3478", start) {
		t.Fatal("a timeout with no witness must not mark the relay")
	}
	if h.marked("r1:3478") {
		t.Fatal("the relay was marked without evidence that the server is up")
	}

	// Another relay carries the peer while this attempt is in flight: now the
	// silence is this relay's and not the server's.
	start2 := *now
	*now = now.Add(2 * time.Second)
	h.notePeerUp("r2:3478", start2)
	*now = now.Add(10 * time.Second)
	if !h.markPeerFailed("r1:3478", start2) {
		t.Fatal("a timeout witnessed by another relay must mark the relay")
	}
}

// The witness has to be SOMEONE ELSE. A relay's own earlier success says
// nothing about why it is failing now.
func TestMarkPeerFailedIgnoresTheRelaysOwnSuccess(t *testing.T) {
	h, now := fixedClock(time.Now())
	start := *now
	*now = now.Add(time.Second)
	h.notePeerUp("r1:3478", start)
	*now = now.Add(time.Second)
	if h.markPeerFailed("r1:3478", start) {
		t.Error("a relay was marked on the strength of its own earlier handshake")
	}
}

// A session that comes up through a marked relay clears the mark: a relay
// whose allow-list was mended returns to use by itself.
func TestNotePeerUpClearsTheMark(t *testing.T) {
	h, now := fixedClock(time.Now())
	h.markPeerRefused("r1:3478", *now)
	*now = now.Add(time.Minute)
	if !h.notePeerUp("r1:3478", *now) {
		t.Fatal("a handshake through the marked relay did not clear its mark")
	}
	if h.marked("r1:3478") {
		t.Error("the mark survived a session coming up through the relay")
	}
}

// The ordered list is honoured while nothing is wrong, and a marked relay is
// stepped over rather than dialled again.
func TestChoosePrefersTheListOrderAndSkipsMarks(t *testing.T) {
	h, now := fixedClock(time.Now())
	cands := []TURNRelay{{Addr: "mine:3478"}, {Addr: "vk1:3478"}, {Addr: "vk2:3478"}}

	got, ok := h.choose(cands, nil, nil)
	if !ok || got.Addr != "mine:3478" {
		t.Fatalf("chose %q (ok=%v), want the first entry", got.Addr, ok)
	}
	h.markPeerRefused("mine:3478", *now)
	got, ok = h.choose(cands, nil, nil)
	if !ok || got.Addr != "vk1:3478" {
		t.Fatalf("chose %q (ok=%v), want the next unmarked entry", got.Addr, ok)
	}
}

// A relay at its quota is skipped WITHOUT being marked: a full quota is not a
// fault, and marking it would keep the slot off it long after a seat freed up.
func TestChooseSkipsAFullRelayWithoutMarkingIt(t *testing.T) {
	h, _ := fixedClock(time.Now())
	cands := []TURNRelay{{Addr: "full:3478"}, {Addr: "free:3478"}}
	got, ok := h.choose(cands, func(r TURNRelay) bool { return r.Addr != "full:3478" }, nil)
	if !ok || got.Addr != "free:3478" {
		t.Fatalf("chose %q (ok=%v), want the relay with room", got.Addr, ok)
	}
	if h.marked("full:3478") {
		t.Error("a relay at its quota was marked — a full quota is not a fault")
	}
}

// With every candidate marked there is nowhere to go until a recovery check
// comes due. Then exactly ONE slot gets it, on a growing interval.
func TestRecoveryCheckIsDueOnceAndClaimed(t *testing.T) {
	h, now := fixedClock(time.Now())
	cands := []TURNRelay{{Addr: "r1:3478"}, {Addr: "r2:3478"}}
	h.markPeerRefused("r1:3478", *now)
	*now = now.Add(time.Second)
	h.markPeerRefused("r2:3478", *now)

	if _, ok := h.choose(cands, nil, nil); ok {
		t.Fatal("a marked relay was handed out before its first check came due")
	}

	*now = now.Add(relayProbeBackoffMin + time.Second)
	got, ok := h.choose(cands, nil, nil)
	if !ok {
		t.Fatal("no recovery check came due after the backoff elapsed")
	}
	if got.Addr != "r1:3478" {
		t.Errorf("checked %q, want the oldest mark first", got.Addr)
	}
	// The check is reserved: a second slot asking right away must get the
	// OTHER relay, never pile onto the same dead one.
	again, ok := h.choose(cands, nil, nil)
	if ok && again.Addr == got.Addr {
		t.Error("the same relay was handed to a second slot inside its claim")
	}

	// And the interval grows while it stays dead.
	*now = now.Add(relayProbeClaim + time.Second)
	if _, ok := h.choose([]TURNRelay{{Addr: "r1:3478"}}, nil, nil); ok {
		t.Error("a failed relay came up again before its doubled backoff")
	}
	*now = now.Add(2 * relayProbeBackoffMin)
	if _, ok := h.choose([]TURNRelay{{Addr: "r1:3478"}}, nil, nil); !ok {
		t.Error("a marked relay never came up again")
	}
}

func TestProbeBackoffGrowsAndIsCapped(t *testing.T) {
	if got := probeBackoff(0); got != relayProbeBackoffMin {
		t.Errorf("first interval is %s, want %s", got, relayProbeBackoffMin)
	}
	if got := probeBackoff(1); got != 2*relayProbeBackoffMin {
		t.Errorf("second interval is %s, want %s", got, 2*relayProbeBackoffMin)
	}
	if got := probeBackoff(100); got != relayProbeBackoffMax {
		t.Errorf("interval after many tries is %s, want the %s cap", got, relayProbeBackoffMax)
	}
}

// The network is a different one now, so what was learned about these relays
// no longer holds: a relay marked on Wi-Fi must not stay out of use on LTE.
func TestPathChangeDropsEveryMark(t *testing.T) {
	h, now := fixedClock(time.Now())
	h.markPeerRefused("r1:3478", *now)
	h.markPeerRefused("r2:3478", *now)
	if h.marksHeld() != 2 {
		t.Fatalf("holding %d marks, want 2", h.marksHeld())
	}
	*now = now.Add(time.Second)
	h.pathChanged()
	if h.marksHeld() != 0 {
		t.Errorf("holding %d marks after a path change, want none", h.marksHeld())
	}
	got, ok := h.choose([]TURNRelay{{Addr: "r1:3478"}}, nil, nil)
	if !ok || got.Addr != "r1:3478" {
		t.Error("the list is not taken from the top again after a path change")
	}
}

// An attempt that BEGAN on the old path says nothing about the new one.
func TestVerdictsFromBeforeAPathChangeAreIgnored(t *testing.T) {
	h, now := fixedClock(time.Now())
	start := *now
	*now = now.Add(time.Second)
	h.pathChanged()
	if h.markPeerRefused("r1:3478", start) {
		t.Error("a refusal from the old path marked a relay on the new one")
	}
}

// ─── the slot plan ────────────────────────────────────────────────────────

// A relay the operator declared unlimited must carry every connection asked
// for — that is the point of running one.
func TestPlanSlotsHonoursAnUnlimitedRelay(t *testing.T) {
	list, _ := ParseTURNServers("mine:3478:0")
	ids := []TURNIdentity{{Creds: TURNCreds{Username: "a"}, Relays: ExpandTURNRelays(list, nil)}}
	plan := planSlots(ids, 40)
	if len(plan) != 40 {
		t.Fatalf("plan has %d slots, want all 40 on the unlimited relay", len(plan))
	}
}

// Every slot carries the whole list, so a slot whose first choice is marked
// has somewhere to go. That absence was the defect behind the VK inbound.
func TestPlanSlotsGivesEverySlotTheWholeList(t *testing.T) {
	plan := planSlots([]TURNIdentity{ident("a", "r1:3478", "r2:3478")}, 4)
	for i, sp := range plan {
		if len(sp.relays) != 2 {
			t.Fatalf("slot %d has %d candidate relays, want both", i, len(sp.relays))
		}
	}
	// And they still spread: consecutive slots prefer different relays.
	if plan[0].preferred() == plan[1].preferred() {
		t.Errorf("slots 0 and 1 both prefer %q — the spread across relays is gone",
			plan[0].preferred())
	}
}

// The second attempt of one dial has to land on the ALTERNATE, which is the
// only reason a second attempt exists. It cannot lean on the marks to steer
// it: an un-witnessed timeout marks nothing, so without the tried set the
// retry would ask the relay that just failed all over again and burn the
// dial's whole budget on it.
func TestChooseSkipsRelaysAlreadyTriedOnThisDial(t *testing.T) {
	h, _ := fixedClock(time.Now())
	cands := []TURNRelay{{Addr: "r1:3478"}, {Addr: "r2:3478"}}

	first, ok := h.choose(cands, nil, nil)
	if !ok || first.Addr != "r1:3478" {
		t.Fatalf("chose %q (ok=%v), want the first entry", first.Addr, ok)
	}
	// Nothing was marked — the timeout had no witness — yet the retry must
	// still move on.
	if h.marked(first.Addr) {
		t.Fatal("the test needs an unmarked first relay to be meaningful")
	}
	second, ok := h.choose(cands, nil, map[string]bool{first.Addr: true})
	if !ok {
		t.Fatal("no relay was offered for the second attempt")
	}
	if second.Addr == first.Addr {
		t.Errorf("the second attempt got %q again — the alternate was never explored", second.Addr)
	}

	// With every candidate spent there is nothing left for this dial, and the
	// slot goes back to its own redial backoff rather than looping.
	if _, ok := h.choose(cands, nil, map[string]bool{"r1:3478": true, "r2:3478": true}); ok {
		t.Error("a relay was offered after every candidate had been tried on this dial")
	}
}

// A recovery check is subject to the same rule: one attempt per relay per
// dial, so a slot whose candidates are all marked does not check the same one
// twice in a row.
func TestRecoveryCheckSkipsRelaysAlreadyTriedOnThisDial(t *testing.T) {
	h, now := fixedClock(time.Now())
	cands := []TURNRelay{{Addr: "r1:3478"}, {Addr: "r2:3478"}}
	h.markPeerRefused("r1:3478", *now)
	h.markPeerRefused("r2:3478", *now)
	*now = now.Add(relayProbeBackoffMin + time.Second)

	got, ok := h.choose(cands, nil, map[string]bool{"r1:3478": true})
	if !ok {
		t.Fatal("no recovery check was offered")
	}
	if got.Addr != "r2:3478" {
		t.Errorf("checked %q, want the candidate this dial has not tried", got.Addr)
	}
}

// A bracketed IPv6 literal with NO annotation must survive. Reading the
// numeric fields off the right end could not tell its port from a quota, so
// it stripped the port and the address stopped parsing altogether.
func TestParseTURNServersHandlesIPv6WithoutAnnotations(t *testing.T) {
	for _, raw := range []string{"[::1]:3478", "[2001:db8::1]:19302"} {
		got, err := ParseTURNServers(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		if len(got) != 1 || got[0].Addr != raw {
			t.Errorf("%q parsed to %v, want the address unchanged", raw, TURNRelayAddrs(got))
		}
		if got[0].HasQuota || got[0].HasPace {
			t.Errorf("%q gained annotations it never named (quota=%v pace=%v)",
				raw, got[0].HasQuota, got[0].HasPace)
		}
	}
}

// And with ONE annotation, which is the quota.
func TestParseTURNServersHandlesIPv6WithQuotaOnly(t *testing.T) {
	got, err := ParseTURNServers("[::1]:3478:0")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got[0].Addr != "[::1]:3478" {
		t.Errorf("addr is %q, want [::1]:3478", got[0].Addr)
	}
	if _, limited := got[0].AllocationLimit(); limited {
		t.Error("quota 0 did not come through as unlimited")
	}
	if got[0].HasPace {
		t.Error("a pace was invented from the port")
	}
}

// An unbracketed IPv6 literal has no reading that is not a guess about which
// colon is the port's, so it is refused rather than guessed at.
func TestParseTURNServersRefusesUnbracketedIPv6(t *testing.T) {
	for _, raw := range []string{"2001:db8::1:3478", "::1:3478", "[::1:3478"} {
		if _, err := ParseTURNServers(raw); err == nil {
			t.Errorf("%q was accepted, want an error", raw)
		}
	}
}

// A slot's OWN seat must not block its own replacement. A full pool is the
// normal case, and the seat is only given back once the replacement is up, so
// counting it meant a slot that died could never be rebuilt: every candidate
// looked full and the dial returned without sending a packet.
func TestRoomOnLockedFreesTheSlotsOwnSeat(t *testing.T) {
	relay := TURNRelay{Addr: "r1:3478"} // no annotation: VK's quota of 10
	p := &SRTPPool{
		identities: []TURNIdentity{{Creds: TURNCreds{Username: "a"}, Endpoints: []string{relay.Addr}}},
		plan:       []slotPlan{{identity: 0, relays: []TURNRelay{relay}}},
		allocs:     make([]*TURNAllocation, 1),
		relayOf:    make([]TURNRelay, 1),
		health:     newRelayHealth(),
		live:       map[string]int{liveKey(0, relay.Addr): TURNAllocationsPerRelay},
	}
	// Slot 0 is one of the ten, and it is being replaced.
	p.relayOf[0] = relay
	if !p.roomOnLocked(0, 0, relay) {
		t.Error("a slot at a full relay cannot rebuild its own allocation")
	}
	// A slot that holds nothing on that relay still sees it as full.
	if p.roomOnLocked(0, 0, TURNRelay{Addr: "other:3478"}) {
		// different relay, so its own count is 0 — this must have room
		t.Log("a different relay has room, as expected")
	}
	p.relayOf[0] = TURNRelay{}
	if p.roomOnLocked(0, 0, relay) {
		t.Error("a slot holding no seat on a full relay was given room on it")
	}
}

// The quota is read from the ANSWER. "486" is three digits, so a relay on a
// port containing them turned every allocate failure into a quota refusal —
// which stops the failover dead and parks the slot for ten minutes.
func TestQuotaErrDoesNotReadTheAddressAsAnErrorCode(t *testing.T) {
	plain := errors.New("dial tcp 203.0.113.5:4860: i/o timeout")
	if got := quotaErr(plain); errors.Is(got, ErrTURNQuota) {
		t.Error("a timeout to a relay on port 4860 was read as a quota refusal")
	}
	// The real thing, typed, is still recognised.
	if got := quotaErr(permErr(stun.CodeAllocQuotaReached)); !errors.Is(got, ErrTURNQuota) {
		t.Error("a 486 answer was not recognised as a quota refusal")
	}
	// And a coded answer that is NOT 486 is not one either, whatever digits
	// its text happens to contain.
	if got := quotaErr(permErr(stun.CodeForbidden)); errors.Is(got, ErrTURNQuota) {
		t.Error("a 403 answer was read as a quota refusal")
	}
}

// The speculative second attempt is rationed across the POOL. The case it
// cannot tell itself apart from is "the server is down", where every relay
// times out and every slot would otherwise spend two full budgets instead of
// one.
func TestSpeculativeAlternateIsRationedAcrossThePool(t *testing.T) {
	h, now := fixedClock(time.Now())
	if !h.claimSpeculativeAlt() {
		t.Fatal("the first slot to look was refused an exploratory attempt")
	}
	if h.claimSpeculativeAlt() {
		t.Error("a second slot explored inside the first one's claim")
	}
	// Past the claim, the interval still holds it back.
	*now = now.Add(relayProbeClaim + time.Second)
	if h.claimSpeculativeAlt() {
		t.Error("a slot explored again before the interval elapsed")
	}
	*now = now.Add(relayProbeBackoffMin)
	if !h.claimSpeculativeAlt() {
		t.Error("no slot could explore again after the interval elapsed")
	}
	// Once something reaches the server, exploring is cheap again.
	h.notePeerUp("r2:3478", *now)
	if !h.claimSpeculativeAlt() {
		t.Error("exploring stayed expensive after a relay carried the peer")
	}
}

// A relay that never answers the ALLOCATE must be marked too, not only one
// whose handshake times out. Going silent is the ordinary way a self-hosted
// relay dies, and it is exactly the case "mine first, VK behind" exists to
// survive. While that failure went unmarked, every slot re-dialled the dead
// address first and paid its full dial timeout, for the life of the tunnel.
func TestASilentRelayIsMarkedOnceAnotherCarriesThePeer(t *testing.T) {
	h, now := fixedClock(time.Now())
	dead, live := "192.0.2.1:3478", "95.163.34.150:19302"

	// Slot 0 tries the dead relay first; nothing has worked yet, so there is
	// no witness and nothing may be marked.
	start0 := *now
	*now = now.Add(5 * time.Second) // a dial timeout
	if h.markPeerFailed(dead, start0) {
		t.Fatal("the first failure marked a relay with no witness")
	}
	// It falls back and comes up on VK.
	if h.notePeerUp(live, *now) {
		t.Fatal("notePeerUp reported clearing a mark that was never set")
	}

	// Slot 1 tries the dead relay; now a witness exists.
	start1 := *now
	*now = now.Add(5 * time.Second)
	if !h.markPeerFailed(dead, start1) {
		t.Fatal("a silent relay was not marked even though another carried the peer")
	}

	// And from here every slot steps straight over it.
	cands := []TURNRelay{{Addr: dead}, {Addr: live}}
	got, ok := h.choose(cands, nil, nil)
	if !ok || got.Addr != live {
		t.Errorf("chose %q (ok=%v), want the live relay — the dead one should be skipped", got.Addr, ok)
	}
}

// The witness may have come from just BEFORE this attempt started. It has to,
// because the pool dials slots one after another: the previous slot's success
// always lands in the gap between two attempts, never during one.
//
// Measured on the phone, 2026-11-21, with an unroutable relay first in the
// list: slot 0 failed at +5 s, came up on VK at +5.2 s, slot 3 then began at
// +5.2 s and failed at +10.2 s — and the strict "answered while in flight"
// rule rejected that success for being 6 s too early. Nothing was ever
// marked, and every third slot went on paying the full dial timeout.
func TestWitnessFromJustBeforeTheAttemptStillCounts(t *testing.T) {
	h, now := fixedClock(time.Now())
	dead, live := "192.0.2.1:3478", "95.163.34.150:19302"

	// A relay carries the peer, and only THEN does the next slot set out.
	h.notePeerUp(live, *now)
	*now = now.Add(500 * time.Millisecond)
	start := *now
	*now = now.Add(5 * time.Second)
	if !h.markPeerFailed(dead, start) {
		t.Fatal("a success from half a second before the attempt was not accepted as a witness")
	}
}

// But a success from long ago is not a witness: the network may have died
// since, and blaming this relay for that would park a working one.
func TestAStaleWitnessDoesNotMark(t *testing.T) {
	h, now := fixedClock(time.Now())
	h.notePeerUp("95.163.34.150:19302", *now)
	*now = now.Add(relayEvidenceWindow + time.Minute)
	start := *now
	*now = now.Add(5 * time.Second)
	if h.markPeerFailed("192.0.2.1:3478", start) {
		t.Error("a success from outside the evidence window was accepted as a witness")
	}
}
