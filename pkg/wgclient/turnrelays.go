// The TURN relay list: which relays a credential may be dialled on, in what
// order, and under what limits.
//
// VK hands a credential two or more relay addresses and ANY VK relay accepts
// ANY VK credential. Until this file existed goloom took that list as an
// unordered bag and pinned each pool slot to one address for the slot's whole
// life (see [slotPlan]) — so a relay that would not carry our peer killed
// every slot pinned to it, permanently, while the other relay sat idle with
// quota to spare. With two relays that is HALF the tunnel, which is what the
// Android client kept hitting on the VK inbound.
//
// The list is now explicit, ordered and overridable, in the same spelling
// anton48/vk-turn-proxy-ios settles on (its "TURN servers" setting and the
// console's -turn-server flag), so one string works for both clients and an
// operator can paste the same text into either:
//
//	host:port[:quota[:pace]][,host:port...]
//
//   - entries are taken IN ORDER; a relay that refuses our peer, or whose
//     handshakes time out while another relay carries one, is marked and the
//     next entry is taken (relayhealth.go);
//   - [TURNServersVK] — the word "$vkurls" — stands for VK's own relays, the
//     ones the credential arrived with, IN ITS PLACE. So
//     "my.own.relay:3478:0:0,$vkurls" runs through the operator's own relay
//     while it answers and falls back to VK's when it does not. The word
//     alone is no override at all;
//   - quota is the relay's limit of allocations PER IDENTITY. 0 means the
//     relay has no limit — the point of a self-hosted relay, where VK's
//     ten-per-credential ceiling does not apply. Absent means VK's
//     [TURNAllocationsPerRelay];
//   - pace is this relay's per-connection budget in KiB/s, the same number in
//     both directions: the client paces its own uplink to it and DECLARES it
//     to the server for the downlink (vkturnsrtp.GroupPace). 0 means no
//     pacer, which again is for a relay with no per-allocation policer of its
//     own. Absent means each side's default. The pace rides on the quota
//     field and never appears without it — both are properties of the relay,
//     and the relay with no quota is the one with no policer.
//
// An empty list is no override: the credential's own VK relays, each with the
// VK defaults. That is the path every link written before this takes.

package wgclient

import (
	"net"
	"strconv"
	"strings"
)

// TURNServersVK is the word in the relay list that stands for VK's own
// relays — the addresses the credential came with — in its place. A "$" so
// that it can never be mistaken for a DNS name; matched case-insensitively by
// [ParseTURNServers] and stored folded.
const TURNServersVK = "$vkurls"

// TURNRelay is one entry of the relay list: an address to dial, or the
// placeholder for VK's own addresses.
type TURNRelay struct {
	// Addr is "host:port". Empty exactly when VK is true.
	Addr string

	// VK marks the [TURNServersVK] placeholder, which [ExpandTURNRelays]
	// replaces with the credential's own addresses.
	VK bool

	// Quota is how many allocations ONE identity may hold on this relay.
	// Meaningful only when HasQuota; zero with HasQuota means no limit.
	Quota    int
	HasQuota bool

	// PaceKiB is the per-connection budget in KiB/s, both directions.
	// Meaningful only when HasPace; zero with HasPace means no pacer.
	PaceKiB int
	HasPace bool
}

// AllocationLimit is how many allocations one identity may hold on this
// relay, and whether there is a limit at all. An entry that named no quota
// takes VK's measured ceiling, because that is what an un-annotated address
// is in practice: one of VK's.
func (r TURNRelay) AllocationLimit() (limit int, limited bool) {
	if !r.HasQuota {
		return TURNAllocationsPerRelay, true
	}
	if r.Quota <= 0 {
		return 0, false
	}
	return r.Quota, true
}

// String renders the entry back in the wire spelling, so a parsed list can be
// logged or handed on without losing its annotations.
func (r TURNRelay) String() string {
	if r.VK {
		return TURNServersVK
	}
	switch {
	case r.HasPace:
		return r.Addr + ":" + strconv.Itoa(r.Quota) + ":" + strconv.Itoa(r.PaceKiB)
	case r.HasQuota:
		return r.Addr + ":" + strconv.Itoa(r.Quota)
	default:
		return r.Addr
	}
}

// TURNRelayListError names the entry of a relay list that is not
// host:port[:quota[:pace]] (nor [TURNServersVK]). It carries the entry rather
// than a position because an operator reads the list as text, not as an index.
type TURNRelayListError struct{ Entry string }

func (e *TURNRelayListError) Error() string {
	return "TURN relay " + strconv.Quote(e.Entry) +
		" is not host:port[:quota[:pace]] (nor " + TURNServersVK + ")"
}

// paceFieldMax is the pace field's ceiling: the declaration the client sends
// the server carries it as a uint16, so 65535 KiB/s (~537 Mbit/s on one
// connection — far above any relay of ours). A larger number in the list is a
// typo, not a rate, and is refused rather than silently truncated.
const paceFieldMax = 0xffff

// ParseTURNServers reads the relay list as the admin panel's field, the
// client's settings and the console flag all spell it: entries separated by
// commas, semicolons or whitespace, each "host:port[:quota[:pace]]" or the
// word [TURNServersVK]. The order is kept; a repeated address is dropped,
// keeping its FIRST spelling, so the earliest — most preferred — annotation
// wins.
//
// An empty string parses to a nil list, which is no override.
func ParseTURNServers(raw string) ([]TURNRelay, error) {
	sep := func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	}
	var out []TURNRelay
	seen := map[string]bool{}
	for _, field := range strings.FieldsFunc(raw, sep) {
		if strings.EqualFold(field, TURNServersVK) {
			if !seen[TURNServersVK] {
				out = append(out, TURNRelay{VK: true})
				seen[TURNServersVK] = true
			}
			continue
		}
		entry, err := parseTURNEntry(field)
		if err != nil {
			return nil, err
		}
		if seen[entry.Addr] {
			continue
		}
		seen[entry.Addr] = true
		out = append(out, entry)
	}
	return out, nil
}

// parseTURNEntry reads one "host:port[:quota[:pace]]".
//
// Read LEFT TO RIGHT, because only the left end of an entry is unambiguous.
// The host comes first — a bracketed IPv6 literal up to its "]", or a name or
// IPv4 address up to the first ":" — and everything after the port is an
// annotation. Taking the numeric fields off the RIGHT instead cannot work:
// "[::1]:3478" ends in digits preceded by a colon exactly like an annotated
// entry does, so the port was stripped as a quota and the address no longer
// parsed at all.
//
// The reading is strict and single: there is no second interpretation to fall
// through to. A four-field entry is host:port:quota:pace or it is an error —
// never re-read as something else — because a pace above [paceFieldMax] that
// fell through to a three-field reading would silently become a quota, and the
// operator would have configured a limit they never typed. An unbracketed
// IPv6 literal is likewise an error rather than a guess: "2001:db8::1:3478"
// has no reading that is not a guess about which colon is the port's.
func parseTURNEntry(raw string) (TURNRelay, error) {
	bad := func() (TURNRelay, error) { return TURNRelay{}, &TURNRelayListError{Entry: raw} }

	var host, rest string
	if strings.HasPrefix(raw, "[") {
		close := strings.IndexByte(raw, ']')
		if close < 0 {
			return bad()
		}
		host = raw[1:close]
		rest = raw[close+1:]
		if !strings.HasPrefix(rest, ":") {
			return bad()
		}
		rest = rest[1:]
	} else {
		i := strings.IndexByte(raw, ':')
		if i <= 0 {
			return bad()
		}
		host = raw[:i]
		rest = raw[i+1:]
		if strings.ContainsAny(host, "[]") {
			return bad()
		}
	}
	if host == "" {
		return bad()
	}

	// What is left is port[:quota[:pace]] — never more.
	fields := strings.Split(rest, ":")
	if len(fields) > 3 {
		return bad()
	}
	if n, err := strconv.Atoi(fields[0]); err != nil || n < 1 || n > 65535 {
		return bad()
	}
	entry := TURNRelay{Addr: net.JoinHostPort(host, fields[0])}
	if len(fields) > 1 {
		q, err := strconv.Atoi(fields[1])
		if err != nil || q < 0 {
			return bad()
		}
		entry.Quota, entry.HasQuota = q, true
	}
	if len(fields) > 2 {
		p, err := strconv.Atoi(fields[2])
		if err != nil || p < 0 || p > paceFieldMax {
			return bad()
		}
		entry.PaceKiB, entry.HasPace = p, true
	}
	return entry, nil
}

// ExpandTURNRelays resolves a parsed list against ONE credential's own VK
// addresses: the [TURNServersVK] placeholder becomes those addresses in its
// place, repeats are dropped, and an empty or placeholder-only list becomes
// the VK addresses alone.
//
// It is per credential on purpose. Each identity is a separate anonymous join
// and VK may name different relays for each, so the list is expanded against
// the addresses THAT identity was given — never against the first identity's,
// which would dial a relay this credential holds no quota on.
func ExpandTURNRelays(list []TURNRelay, vk []string) []TURNRelay {
	if len(list) == 0 {
		return vkRelays(vk)
	}
	out := make([]TURNRelay, 0, len(list)+len(vk))
	seen := map[string]bool{}
	add := func(r TURNRelay) {
		if r.Addr == "" || seen[r.Addr] {
			return
		}
		seen[r.Addr] = true
		out = append(out, r)
	}
	for _, entry := range list {
		if entry.VK {
			for _, r := range vkRelays(vk) {
				add(r)
			}
			continue
		}
		add(entry)
	}
	return out
}

// vkRelays is VK's own addresses as un-annotated entries: VK's quota, each
// side's default pace.
func vkRelays(vk []string) []TURNRelay {
	out := make([]TURNRelay, 0, len(vk))
	seen := map[string]bool{}
	for _, addr := range vk {
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, TURNRelay{Addr: addr})
	}
	return out
}

// TURNRelayAddrs is the addresses of a list, for the callers that still only
// need to know where to dial.
func TURNRelayAddrs(list []TURNRelay) []string {
	out := make([]string, 0, len(list))
	for _, r := range list {
		if r.Addr != "" {
			out = append(out, r.Addr)
		}
	}
	return out
}

// FormatTURNRelays renders a list back to the one-line spelling an operator
// typed, for the log line that says what a session is working from.
func FormatTURNRelays(list []TURNRelay) string {
	parts := make([]string, 0, len(list))
	for _, r := range list {
		parts = append(parts, r.String())
	}
	return strings.Join(parts, ",")
}
