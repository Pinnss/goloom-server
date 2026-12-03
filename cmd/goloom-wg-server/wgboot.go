package main

import (
	"context"
	"log"

	"github.com/Pinnss/goloom-server/internal/inbound"
	"github.com/Pinnss/goloom-server/internal/wgprovision"
)

// Seams so ensureWGInterfaces is testable without a WireGuard host.
var (
	ensureIface   = wgprovision.EnsureInterfaceUp
	inspectIfaces = wgprovision.InspectInterfaces
)

// managedIface is one WG interface an enabled inbound forwards into.
type managedIface struct {
	name     string
	tag      string
	wantPort int
}

// ensureWGInterfaces re-creates the kernel WireGuard interfaces the inbounds
// forward into, when the host no longer has them up, and states the verdict
// for each one.
//
// Must run BEFORE the inbounds start. A relay whose interface is absent fails
// only on the loopback hop into kernel WireGuard — everything the client can
// observe (TURN allocation, DTLS-SRTP handshake, group assembly) succeeds — so
// the tunnel reports "connected" and carries nothing. Diagnosing that from the
// client side is near-impossible; the fix is to never get there, and to leave
// the journal saying plainly what the server found so the next person does not
// have to re-derive it.
func ensureWGInterfaces(ctx context.Context, specs []inbound.Spec, lg *log.Logger) {
	var managed []managedIface
	seen := make(map[string]bool)
	for _, spec := range specs {
		if !spec.Enabled || spec.WGInterface == "" || seen[spec.WGInterface] {
			continue
		}
		seen[spec.WGInterface] = true
		managed = append(managed, managedIface{spec.WGInterface, spec.Tag, portFromEndpoint(spec.WGEndpoint)})
	}
	if len(managed) == 0 {
		return
	}

	for _, m := range managed {
		if ctx.Err() != nil {
			lg.Printf("WG: shutting down, skipping the remaining interface checks")
			return
		}
		// Printed BEFORE the call: bringing an interface up waits on a systemd
		// job, and a journal that simply stops is the worst thing to hand an
		// operator who is already mid-outage.
		lg.Printf("WG: checking %s for inbound %q", m.name, m.tag)

		brought, err := ensureIface(ctx, m.name, "")
		switch {
		case err != nil:
			// Not fatal: one broken inbound must not keep the others down.
			lg.Printf("WG: %s (inbound %q) is NOT up and could not be brought up: %v", m.name, m.tag, err)
		case brought:
			lg.Printf("WG: %s was down — brought up and enabled for boot (inbound %q)", m.name, m.tag)
		}
	}

	// An interface that is up on the wrong port fails exactly like a missing
	// one, so it is worth naming here rather than at 3am.
	havePort := make(map[string]int, len(managed))
	for _, info := range inspectIfaces() {
		havePort[info.Name] = info.ListenPort
	}
	for _, m := range managed {
		have, known := havePort[m.name]
		switch {
		case !known:
			lg.Printf("WG: %s is NOT up — inbounds bound to it will accept clients and carry no traffic", m.name)
		case m.wantPort > 0 && have != m.wantPort:
			lg.Printf("WG: %s listens on :%d but its inbound forwards to :%d — traffic will be refused", m.name, have, m.wantPort)
		}
	}
}
