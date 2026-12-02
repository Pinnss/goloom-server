package admin

import "testing"

// The host baked into a vk-turn client link is the one VK's relay will forward
// our tunnel to. Getting it wrong is silent and total: allocations come up,
// the handshake goes nowhere, and the client reports a network problem.
//
// It went wrong for real on the pinmfk test box (2026-11-20). The box changed
// IPv4 in October; nothing in goloom noticed, because the address was only
// written in admin.public_url, and that address had meanwhile been REASSIGNED
// to somebody else's machine. Every link the panel emitted pointed VK at a
// stranger. These cases pin the derivation that reads it.
func TestPublicHostForLink(t *testing.T) {
	cases := []struct {
		name string
		// The two fields the derivation reads, spelled as the YAML spells
		// them: admin.public_endpoint_hint and admin.public_url.
		hint, url string
		want      string
		wantErr   bool
	}{
		{
			// What the test box runs now. public_endpoint_hint is absent from
			// the config, so New() leaves it at its loopback default, and the
			// host has to come from public_url.
			name: "loopback hint falls through to public_url",
			hint: "127.0.0.1:51820",
			url:  "https://185.195.65.48:9444",
			want: "185.195.65.48",
		},
		{
			// The hint wins when it names a real address — it is the field
			// meant for this, and an operator who sets it means it.
			name: "hint wins over public_url",
			hint: "203.0.113.7:56002",
			url:  "https://198.51.100.9:9444",
			want: "203.0.113.7",
		},
		{
			// A hint NEEDS a port. The same field fills [Peer] Endpoint in the
			// downloadable .conf, which is meaningless without one, so a bare
			// address is ignored and the derivation falls through — quietly,
			// which is the trap: with no public_url behind it there is no
			// link at all, only the error naming both fields.
			name:    "a hint without a port is ignored",
			hint:    "203.0.113.7",
			url:     "",
			wantErr: true,
		},
		{
			name: "a hint without a port falls through to public_url",
			hint: "203.0.113.7",
			url:  "https://185.195.65.48:9444",
			want: "185.195.65.48",
		},
		{
			// A path on the URL is not part of the host. The panel lives under
			// a secret base_path on that box, so the URL may well carry one.
			name: "public_url with a path",
			hint: "127.0.0.1:51820",
			url:  "https://185.195.65.48:9444/some-prefix/",
			want: "185.195.65.48",
		},
		{
			// Both loopback is an ERROR, not a link: a link naming 127.0.0.1
			// as the peer is useless from a phone, and failing loudly is how
			// the operator finds out before distributing it.
			name:    "both loopback is refused",
			hint:    "127.0.0.1:51820",
			url:     "https://127.0.0.1:9444",
			wantErr: true,
		},
		{
			name:    "nothing set is refused",
			hint:    "",
			url:     "",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{opts: Options{PublicEndpointHint: tc.hint, PublicURL: tc.url}}
			got, err := s.publicHostForLink()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got host %q, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("publicHostForLink: %v", err)
			}
			if got != tc.want {
				t.Errorf("host is %q, want %q", got, tc.want)
			}
		})
	}
}

// An empty config must yield an error rather than something link-shaped: a
// link needs a real address, and failing loudly is how the operator finds out
// before distributing one.
func TestPublicHostForLinkRefusesAnEmptyConfig(t *testing.T) {
	s := &Server{opts: Options{}}
	if host, err := s.publicHostForLink(); err == nil {
		t.Errorf("an empty config yielded host %q; want an error", host)
	}
}
