package components

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Pinnss/goloom-server/internal/inbound"
	"github.com/Pinnss/goloom-server/internal/relay"
)

func renderClients(t *testing.T, clients []relay.ClientStatus, active uint64) string {
	t.Helper()
	var sb strings.Builder
	if err := RelayClients(clients, active).Render(context.Background(), &sb); err != nil {
		t.Fatalf("render: %v", err)
	}
	return sb.String()
}

func client(id string, mod func(*relay.ClientStatus)) relay.ClientStatus {
	c := relay.ClientStatus{
		ID:        id,
		Announced: true,
		Conns:     10,
		Relays:    []relay.RelayUse{{Addr: "95.163.34.150", Conns: 10}},
		Since:     time.Now().Add(-12 * time.Minute),
		LastSeen:  time.Now(),
		UpBytes:   2048,
		DownBytes: 4096,
	}
	if mod != nil {
		mod(&c)
	}
	return c
}

func TestRelayClientsEmpty(t *testing.T) {
	got := renderClients(t, nil, 0)
	if !strings.Contains(got, "никто не подключен") {
		t.Errorf("idle relay does not say so: %s", got)
	}
}

// The outage signature, rendered: allocations are up and no client is behind
// them, which means nothing can be carrying traffic. Saying "никто не
// подключен" there would be a lie — the connections exist.
func TestRelayClientsFlagsConnectionsWithoutAClient(t *testing.T) {
	got := renderClients(t, nil, 10)
	if !strings.Contains(got, "10 соединений") {
		t.Errorf("does not name the live connections: %s", got)
	}
	if !strings.Contains(got, "трафик не идёт") {
		t.Errorf("does not say traffic cannot be flowing: %s", got)
	}
	if strings.Contains(got, "никто не подключен") {
		t.Errorf("reported an idle relay although connections are up: %s", got)
	}
}

func TestRelayClientsRendersOneClient(t *testing.T) {
	got := renderClients(t, []relay.ClientStatus{client("abcdef0123456789aa", nil)}, 10)

	for _, want := range []string{
		"Клиенты: 1",
		"аллокаций 10",
		"abcdef012345", // truncated id
		"10 аллок.",
		"95.163.34.150 ×10",
		"2.0 KB", // up
		"4.0 KB", // down
		"в сети 12м",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "drop") {
		t.Errorf("showed a drop counter at zero: %s", got)
	}
}

func TestRelayClientsShowsDropsOnlyWhenNonZero(t *testing.T) {
	got := renderClients(t, []relay.ClientStatus{
		client("aa", func(c *relay.ClientStatus) { c.DownDropped = 7 }),
	}, 10)
	if !strings.Contains(got, "drop 7") {
		t.Errorf("drops not shown: %s", got)
	}
}

// A client that has never carried a packet is attached, not connected.
func TestRelayClientsMarksASilentClient(t *testing.T) {
	got := renderClients(t, []relay.ClientStatus{
		client("aa", func(c *relay.ClientStatus) { c.LastSeen = time.Time{} }),
	}, 10)
	if !strings.Contains(got, "молчит") {
		t.Errorf("silent client not marked: %s", got)
	}
	if !strings.Contains(got, "text-danger") {
		t.Errorf("silent client not coloured as a problem: %s", got)
	}
}

func TestRelayClientsExplainsAHelloLessClient(t *testing.T) {
	got := renderClients(t, []relay.ClientStatus{
		client("aa", func(c *relay.ClientStatus) { c.Announced = false; c.Conns = 1 }),
	}, 30)
	if !strings.Contains(got, "без group-hello") {
		t.Errorf("hello-less client not explained: %s", got)
	}
}

// Thirty hello-less allocations are thirty groups; the list must not bury the
// rest of the card.
func TestRelayClientsCapsTheList(t *testing.T) {
	var many []relay.ClientStatus
	for i := 0; i < relayClientsShown+3; i++ {
		many = append(many, client(fmt.Sprintf("client%02d", i), nil))
	}
	got := renderClients(t, many, uint64(len(many)))

	if n := strings.Count(got, "<li"); n != relayClientsShown {
		t.Errorf("rendered %d rows, want the %d-row cap", n, relayClientsShown)
	}
	if !strings.Contains(got, "+3 ещё") {
		t.Errorf("does not account for the hidden rows: %s", got)
	}
	if !strings.Contains(got, fmt.Sprintf("Клиенты: %d", len(many))) {
		t.Errorf("heading should still count every client: %s", got)
	}
}

// No <details>: the dashboard replaces the card once a second from SSE, which
// would snap a collapsible shut on every tick.
func TestRelayClientsIsNotCollapsible(t *testing.T) {
	got := renderClients(t, []relay.ClientStatus{client("aa", nil)}, 10)
	if strings.Contains(got, "<details") {
		t.Errorf("client list is collapsible, which SSE would reset every second: %s", got)
	}
}

func TestHumanDur(t *testing.T) {
	for _, tc := range []struct {
		in   time.Duration
		want string
	}{
		{-time.Second, "0с"},
		{0, "0с"},
		{900 * time.Millisecond, "0с"},
		{59 * time.Second, "59с"},
		{time.Minute, "1м"},
		{90 * time.Minute, "1ч 30м"},
		{25 * time.Hour, "1д 1ч"},
	} {
		if got := humanDur(tc.in); got != tc.want {
			t.Errorf("humanDur(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestClientLiveClass(t *testing.T) {
	for _, tc := range []struct {
		name string
		last time.Time
		want string
	}{
		{"never", time.Time{}, "text-danger"},
		{"now", time.Now(), "text-accent"},
		// Below the keepalive floors nothing is wrong yet: WireGuard's
		// PersistentKeepalive is 25s and our client probes every 30s.
		{"20s ago — inside the keepalive window", time.Now().Add(-20 * time.Second), "text-accent"},
		{"30s ago — exactly one probe cycle", time.Now().Add(-30 * time.Second), "text-accent"},
		{"60s ago — a beat missed", time.Now().Add(-60 * time.Second), "text-warn"},
		{"5m ago — gone", time.Now().Add(-5 * time.Minute), "text-danger"},
	} {
		got := clientLiveClass(relay.ClientStatus{LastSeen: tc.last})
		if got != tc.want {
			t.Errorf("%s: clientLiveClass = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestDumpInboundCardPreview renders the dashboard cards to a standalone HTML
// file so a human can look at them without a server, a relay or a phone:
//
//	GOLOOM_UI_DUMP=/tmp/cards.html go test ./internal/admin/ui/components/ -run DumpInboundCard
//
// Skipped unless the variable is set. Markup assertions cannot tell whether a
// card is readable, and the client list is the part an operator reads under
// pressure.
func TestDumpInboundCardPreview(t *testing.T) {
	out := os.Getenv("GOLOOM_UI_DUMP")
	if out == "" {
		t.Skip("set GOLOOM_UI_DUMP=<path.html> to render a preview")
	}
	css, err := os.ReadFile(filepath.Join("..", "..", "static", "tailwind.css"))
	if err != nil {
		t.Fatalf("read stylesheet: %v", err)
	}
	f, err := os.Create(out)
	if err != nil {
		t.Fatalf("create %s: %v", out, err)
	}
	defer f.Close()

	if _, err := fmt.Fprintf(f, `<!doctype html><html><head><meta charset="utf-8">`+
		`<title>Goloom cards</title><style>%s</style></head>`+
		`<body class="min-h-screen bg-bg text-slate-100 font-sans antialiased p-4">`, css); err != nil {
		t.Fatal(err)
	}
	if err := InboundCardList(previewStatuses()).Render(context.Background(), f); err != nil {
		t.Fatalf("render: %v", err)
	}
	if _, err := fmt.Fprint(f, `</body></html>`); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", out)
}

// previewStatuses covers the three states worth eyeballing: a healthy client
// spread over both relays, a hello-less straggler that is dropping packets, a
// client that has not carried anything yet — plus an inbound with live
// connections and no client (the 2026-10-16 outage) and an idle one.
func previewStatuses() []inbound.Status {
	now := time.Now()
	vk := inbound.Status{
		ID: "1f035e7489479c6b230257ce", Tag: "vk-test", Enabled: true, Running: true,
		Phase: "relaying", Meeting: "https://vk.com/call/join/AmMgBmKMd6Wei0nBvp0uQC7IGgltlMzw",
		WGEndpoint: "127.0.0.1:51901", WGIface: "wg1",
		RelayListen: "0.0.0.0:56002", RelayActive: 35, RelayAccepted: 412,
		RelayClients: []relay.ClientStatus{
			{
				ID: "b078524391aa0c3d4e5f60718293a4b5", Announced: true, Conns: 30,
				Relays:    []relay.RelayUse{{Addr: "95.163.34.150", Conns: 17}, {Addr: "95.163.34.182", Conns: 13}},
				Since:     now.Add(-14 * time.Minute),
				LastSeen:  now.Add(-200 * time.Millisecond),
				UpPackets: 812004, UpBytes: 201257276, DownPackets: 744190, DownBytes: 184068308,
			},
			{
				ID: "7c1d9e0fa2b3c4d5e6f708192a3b4c5d", Announced: false, Conns: 1,
				Relays:    []relay.RelayUse{{Addr: "95.163.34.150", Conns: 1}},
				Since:     now.Add(-45 * time.Second),
				LastSeen:  now.Add(-6 * time.Second),
				UpPackets: 94, UpBytes: 18204, DownPackets: 88, DownBytes: 16900, DownDropped: 3,
			},
			{
				ID: "0099aabbccddeeff00112233445566ff", Announced: true, Conns: 4,
				Relays: []relay.RelayUse{{Addr: "95.163.34.182", Conns: 4}},
				Since:  now.Add(-3 * time.Second),
			},
		},
	}
	stuck := vk
	stuck.ID, stuck.Tag = "stuck", "vk-stuck"
	stuck.RelayClients, stuck.RelayActive = nil, 10

	idle := vk
	idle.ID, idle.Tag, idle.Phase = "idle", "vk-idle", "waiting_peer"
	idle.RelayClients, idle.RelayActive = nil, 0

	return []inbound.Status{vk, stuck, idle}
}

// The one line that says the tunnel is dead must not be the faintest thing on
// the card; an idle relay, which is normal, stays muted.
func TestRelayClientsColoursTheBrokenStateLoudly(t *testing.T) {
	broken := renderClients(t, nil, 10)
	if !strings.Contains(broken, "text-danger") {
		t.Errorf("connections-without-a-client is not flagged as a problem: %s", broken)
	}
	idle := renderClients(t, nil, 0)
	if strings.Contains(idle, "text-danger") {
		t.Errorf("an idle relay is rendered as an error: %s", idle)
	}
}

// The regression that mattered: an idle client is silent between probes, and
// the first cut coloured anything over 3s as a problem — so a healthy tunnel
// carrying nothing rendered red on most ticks.
func TestIdleClientWithinTheKeepaliveWindowIsNotAnAlarm(t *testing.T) {
	for _, quiet := range []time.Duration{time.Second, 10 * time.Second, 25 * time.Second, 30 * time.Second} {
		got := renderClients(t, []relay.ClientStatus{
			client("aa", func(c *relay.ClientStatus) { c.LastSeen = time.Now().Add(-quiet) }),
		}, 10)
		if strings.Contains(got, "text-danger") || strings.Contains(got, "text-warn") {
			t.Errorf("a client last seen %v ago is flagged, but keepalive is 25s and the probe cycle 30s", quiet)
		}
	}
}

// One hello-less phone on thirty allocations is thirty groups. Reporting that
// as thirty clients is precisely the miscount this panel exists to fix.
func TestHeadingCountsDevicesNotGroups(t *testing.T) {
	var cs []relay.ClientStatus
	cs = append(cs, client("named", nil))
	for i := 0; i < 4; i++ {
		cs = append(cs, client(fmt.Sprintf("anon%d", i), func(c *relay.ClientStatus) {
			c.Announced = false
			c.Conns = 1
		}))
	}
	got := renderClients(t, cs, 5)

	if strings.Contains(got, "Клиенты: 5") {
		t.Errorf("counted groups as clients: %s", got)
	}
	if !strings.Contains(got, "Клиенты: 1") || !strings.Contains(got, "4 неопознанных") {
		t.Errorf("heading does not separate named clients from stray allocations: %s", got)
	}
}

// Packet counts alongside the byte totals, matching the card's own ↑/↓ rows —
// which also gives the drop figure the denominator it was missing.
func TestClientRowShowsPacketsWithBytes(t *testing.T) {
	got := renderClients(t, []relay.ClientStatus{
		client("aa", func(c *relay.ClientStatus) {
			c.UpPackets, c.DownPackets, c.DownDropped = 1000, 900, 7
		}),
	}, 10)
	for _, want := range []string{"↑ 1000 / 2.0 KB", "↓ 900 / 4.0 KB", "drop 7 пак."} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

// A relay that cannot enumerate clients must not get the client block at all:
// nil clients with live connections is the OUTAGE banner, and a healthy
// legacy vk-turn inbound reports exactly that shape.
func TestInboundCardOmitsClientsForARelayThatDoesNotTrackThem(t *testing.T) {
	legacy := inbound.Status{
		ID: "legacy", Tag: "vk-turn-legacy", Enabled: true, Running: true, Phase: "relaying",
		WGEndpoint: "127.0.0.1:51901", RelayListen: "0.0.0.0:56000",
		RelayActive: 10, RelayAccepted: 100,
		RelayClients: nil, RelayClientsSupported: false,
	}
	var sb strings.Builder
	if err := InboundCard(legacy).Render(context.Background(), &sb); err != nil {
		t.Fatalf("render: %v", err)
	}
	got := sb.String()
	if strings.Contains(got, "трафик не идёт") {
		t.Errorf("healthy legacy inbound shows the outage banner: %s", got)
	}
	if !strings.Contains(got, "10 / 100") {
		t.Errorf("legacy inbound lost its Active/Accepted row: %s", got)
	}

	// The same shape on a relay that DOES track clients is the real outage.
	srtp := legacy
	srtp.RelayClientsSupported = true
	sb.Reset()
	if err := InboundCard(srtp).Render(context.Background(), &sb); err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(sb.String(), "трафик не идёт") {
		t.Error("a client-tracking relay with connections and no clients must still raise the alarm")
	}
}
