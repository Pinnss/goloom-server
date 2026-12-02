package wgclient

import (
	"testing"

	"github.com/Pinnss/goloom-server/internal/relay/vkturn"
)

// The server emits the relay list in the connection link and the client reads
// it back: one field, one spelling, both ends of goloom. The field name is
// anton48's own, so their iOS client reads a goloom link and ours reads
// theirs — which is the only reason this has to round-trip through the exact
// JSON key rather than a name of our choosing.
func TestRelayOverrideRoundTripsThroughTheLink(t *testing.T) {
	const override = "my.relay.example:3478:0:0,$vkurls"
	link, err := vkturn.BuildAnton48Link(vkturn.LinkParams{
		ClientPrivateKey:   "cGxhY2Vob2xkZXIta2V5LWNsaWVudC0zMi1ieXRlcw==",
		ServerPublicKey:    "cGxhY2Vob2xkZXIta2V5LXNlcnZlci0zMi1ieXRlcw==",
		PresharedKey:       "cGxhY2Vob2xkZXIta2V5LXBzay0zMi1ieXRlcy0wMDA=",
		TunnelAddress:      "10.66.1.2/24",
		VKLink:             "https://vk.ru/call/join/placeholder",
		PeerAddress:        "198.51.100.7:56001",
		UseSrtp:            true,
		TurnServerOverride: override,
	})
	if err != nil {
		t.Fatalf("build link: %v", err)
	}

	cfg, err := FromVKTurnProxyLink(link)
	if err != nil {
		t.Fatalf("parse link: %v", err)
	}
	if cfg.VKTurnSRTP.TurnServers != override {
		t.Fatalf("relay list came back as %q, want %q", cfg.VKTurnSRTP.TurnServers, override)
	}

	list, err := ParseTURNServers(cfg.VKTurnSRTP.TurnServers)
	if err != nil {
		t.Fatalf("the list the server emitted does not parse on the client: %v", err)
	}
	relays := ExpandTURNRelays(list, []string{"vk1:3478", "vk2:3478"})
	want := []string{"my.relay.example:3478", "vk1:3478", "vk2:3478"}
	got := TURNRelayAddrs(relays)
	if len(got) != len(want) {
		t.Fatalf("expanded to %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("position %d is %q, want %q", i, got[i], want[i])
		}
	}
}

// An operator who runs no relay of their own must get the same link as
// before: the field is omitted entirely, so nothing changes for them.
func TestLinkOmitsAnEmptyRelayOverride(t *testing.T) {
	params := vkturn.LinkParams{
		ClientPrivateKey: "cGxhY2Vob2xkZXIta2V5LWNsaWVudC0zMi1ieXRlcw==",
		ServerPublicKey:  "cGxhY2Vob2xkZXIta2V5LXNlcnZlci0zMi1ieXRlcw==",
		PresharedKey:     "cGxhY2Vob2xkZXIta2V5LXBzay0zMi1ieXRlcy0wMDA=",
		TunnelAddress:    "10.66.1.2/24",
		VKLink:           "https://vk.ru/call/join/placeholder",
		PeerAddress:      "198.51.100.7:56001",
		UseSrtp:          true,
	}
	withField, err := vkturn.BuildAnton48Link(params)
	if err != nil {
		t.Fatalf("build link: %v", err)
	}
	params.TurnServerOverride = "   "
	blankField, err := vkturn.BuildAnton48Link(params)
	if err != nil {
		t.Fatalf("build link: %v", err)
	}
	if withField != blankField {
		t.Error("whitespace in the relay field changed the link; it must be treated as unset")
	}
	cfg, err := FromVKTurnProxyLink(withField)
	if err != nil {
		t.Fatalf("parse link: %v", err)
	}
	if cfg.VKTurnSRTP.TurnServers != "" {
		t.Errorf("relay list is %q, want empty — no override", cfg.VKTurnSRTP.TurnServers)
	}
}

// A malformed list is caught where the operator can still be told which entry
// is wrong, not at connect time where it would read as a network failure.
func TestLinkWithAMalformedRelayListIsRefused(t *testing.T) {
	link, err := vkturn.BuildAnton48Link(vkturn.LinkParams{
		ClientPrivateKey:   "cGxhY2Vob2xkZXIta2V5LWNsaWVudC0zMi1ieXRlcw==",
		ServerPublicKey:    "cGxhY2Vob2xkZXIta2V5LXNlcnZlci0zMi1ieXRlcw==",
		PresharedKey:       "cGxhY2Vob2xkZXIta2V5LXBzay0zMi1ieXRlcy0wMDA=",
		TunnelAddress:      "10.66.1.2/24",
		VKLink:             "https://vk.ru/call/join/placeholder",
		PeerAddress:        "198.51.100.7:56001",
		UseSrtp:            true,
		TurnServerOverride: "this-has-no-port",
	})
	if err != nil {
		t.Fatalf("build link: %v", err)
	}
	if _, err := FromVKTurnProxyLink(link); err == nil {
		t.Error("a link naming a malformed relay was accepted")
	}
}
