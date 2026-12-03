//go:build windows

// Windows implementation of the vk-turn-srtp client session.
//
// Flow:
//   1. VK anonymous-auth ladder → TURN credentials + relay URLs
//      (reuses internal/sfu/vkcalls.DoAuth, the same chain the SFU
//      vk-calls transport uses; captcha solver is the same AutoProxy
//      one autoWG_windows uses for vk-calls auto-mode).
//   2. TURN ALLOCATE against the first reachable VK TURN node.
//   3. DTLS-SRTP handshake through the TURN relay to the goloom
//      server's vk-turn-srtp listener (peerAddress from the link).
//   4. Wintun TUN device + wireguard-go userspace, bound to a
//      [SRTPBind] that pipes WG packets through the SRTP wrapped
//      conn instead of a real UDP socket.
//   5. Default-route the box through the new TUN, idle until ctx
//      cancellation, tear everything down.

package wgclient

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.zx2c4.com/wireguard/device"

	"github.com/Pinnss/goloom-server/internal/identity"
	"github.com/Pinnss/goloom-server/internal/sfu/vkcalls"
	"github.com/Pinnss/goloom-server/internal/tun"
	"github.com/Pinnss/goloom-server/pkg/vkauth"
)

// runVKTurnSRTPSession runs one connect attempt. Returns when the
// session ends (ctx cancelled or any setup step fails). Caller —
// typically [Service.runOnce] — handles retry / backoff.
//
// rm is the active RouteManager from supervise(); SetDefaultRoute is
// called on it once the wg device is up. svc is optional and goes
// unused here for now (state-probe parity with autoWG can come
// later if needed).
func runVKTurnSRTPSession(ctx context.Context, lg *log.Logger, cfg Config, rmAny any) error {
	rm, _ := rmAny.(*tun.RouteManager)

	if cfg.Transport != "vk-turn-srtp" {
		return fmt.Errorf("vk-turn-srtp session called for transport=%q", cfg.Transport)
	}
	if cfg.VKTurnSRTP.PeerAddress == "" {
		return errors.New("vk-turn-srtp: missing PeerAddress")
	}
	if cfg.Meeting == "" || strings.Contains(cfg.Meeting, "REPLACE_ME") {
		return errors.New("vk-turn-srtp: missing VK call URL (paste a working vk.com/call/join/<id> into the config)")
	}
	if !cfg.WG.Valid() {
		return errors.New("vk-turn-srtp: incomplete WG identity (private key + server pubkey + tunnel address required)")
	}

	// ── 1. VK auth: get TURN credentials ───────────────────────────
	shortID := parseVKShortID(cfg.Meeting)
	if shortID == "" {
		return fmt.Errorf("vk-turn-srtp: can't parse short id out of %q", cfg.Meeting)
	}

	solver := vkauth.AutoProxyCaptchaSolver(2*time.Minute, lg, nil)
	authCtx, authCancel := context.WithTimeout(ctx, 3*time.Minute)
	authRes, err := vkcalls.DoAuth(authCtx, lg, vkcalls.AuthSpec{
		ShortID: shortID,
		// VK's getAnonymousToken requires a non-empty display name —
		// without it the request fails with "vk error 100: name is
		// undefined" at step 1. Generate a plausible Russian name
		// the same way the SFU vk-calls transport does (see
		// internal/sfu/vkcalls/transport.go).
		Name:     identity.NameOrGenerate(cfg.DisplayName),
		DeviceID: uuid.NewString(),
		Solver:   solver,
	})
	authCancel()
	if err != nil {
		return fmt.Errorf("vk-turn-srtp: VK auth: %w", err)
	}
	if len(authRes.TurnURLs) == 0 {
		return errors.New("vk-turn-srtp: VK returned 0 TURN URLs")
	}
	lg.Printf("vk-turn-srtp: VK auth ok — %d TURN URL(s), peer_id=%s", len(authRes.TurnURLs), authRes.PeerID)

	// ── 2. N parallel TURN ALLOCATE + DTLS-SRTP sessions ───────────
	// VK shapes per-allocation TURN traffic, so a single allocation
	// caps at ~7-9 KB/s on the legacy path and ~250 KB/s on the
	// SRTP path. Anton48 build125 ships 10 by default; we follow
	// the same convention unless caller overrides via the link.
	numConns := cfg.VKTurnSRTP.NumConnections
	if numConns <= 0 {
		numConns = 10
	}
	// TCP is the default since anton48 build128 — VK's per-cred
	// allocation-rate throttle hits 36-58% of UDP attempts but ~0%
	// on TCP. UseUDPForTURN flips back to UDP for networks that
	// block TCP-to-relay.
	creds := TURNCreds{
		Username: authRes.TurnUser,
		Password: authRes.TurnPass,
		UseTCP:   !cfg.VKTurnSRTP.UseUDPForTURN,
	}

	// Build a working list of TURN endpoints (UDP-only; turns://
	// would need TCP/TLS via pion which we don't wire up yet).
	turnEndpoints := make([]string, 0, len(authRes.TurnURLs))
	for _, raw := range authRes.TurnURLs {
		if strings.HasPrefix(raw, "turns:") {
			continue
		}
		if hp := parseTURNHostPort(raw); hp != "" {
			turnEndpoints = append(turnEndpoints, hp)
		}
	}
	if len(turnEndpoints) == 0 {
		return errors.New("vk-turn-srtp: VK returned no usable TURN endpoints (all were turns:// or unparseable)")
	}

	// The desktop path authenticates once, so it has a single identity. Its
	// ceiling is therefore the per-credential quota; pooling identities is a
	// mobile feature for now because each one costs a pass through the captcha.
	relayOverride, err := ParseTURNServers(cfg.VKTurnSRTP.TurnServers)
	if err != nil {
		return fmt.Errorf("vk-turn-srtp: turn relay list: %w", err)
	}
	relays := ExpandTURNRelays(relayOverride, turnEndpoints)
	if len(relays) == 0 {
		return fmt.Errorf("vk-turn-srtp: no usable TURN relays (VK returned none over UDP and the link names no override)")
	}
	if len(relayOverride) > 0 {
		lg.Printf("vk-turn-srtp: relay list from the link: %s (expanded: %s)",
			FormatTURNRelays(relayOverride), FormatTURNRelays(relays))
	}
	identities := []TURNIdentity{{Creds: creds, Endpoints: turnEndpoints, Relays: relays}}
	pool, srtpConns, err := NewSRTPPool(ctx, identities, cfg.VKTurnSRTP.PeerAddress, numConns, lg)
	if err != nil {
		return fmt.Errorf("vk-turn-srtp: %w", err)
	}
	poolOwned := true
	defer func() {
		if poolOwned {
			pool.Close()
			for _, c := range srtpConns {
				if c != nil {
					_ = c.Close()
				}
			}
		}
	}()
	up := 0
	for _, c := range srtpConns {
		if c != nil {
			up++
		}
	}
	if up < numConns {
		// The failed slots keep their index and start dead, so the bind's
		// watchdog redials exactly those — the pool can still reach numConns.
		lg.Printf("vk-turn-srtp: %d/%d conns up at setup — the watchdog will keep retrying the rest", up, numConns)
	}

	// ── 4. Wintun + wireguard-go bound to the SRTP conn ─────────────
	dns := cfg.WG.DNS
	if len(dns) == 0 {
		dns = []string{"1.1.1.1", "8.8.8.8"}
	}
	mtu := cfg.VKTurnSRTP.MTU
	if mtu == 0 {
		mtu = 1280
	}
	tunDev, err := tun.CreateTUN(autoWGTunName, cfg.WG.ClientAddr, mtu, dns, lg)
	if err != nil {
		return fmt.Errorf("vk-turn-srtp: wintun create: %w", err)
	}
	tunOwned := true
	defer func() {
		if tunOwned && tunDev.Dev != nil {
			tunDev.Dev.Close()
		}
	}()

	bind := NewSRTPBind(srtpConns)
	bind.SetLogger(lg)
	// Registered first so it runs LAST: every wgDev.Close() below — deferred or
	// explicit — only stops the bind's receive side, because wireguard-go cycles
	// Close/Open on each bring-up. The conns are released here, once the device
	// is already down.
	defer func() { _ = bind.Shutdown() }()
	// Dead allocations are rebuilt instead of only retired, so the pool cannot
	// silently shrink to nothing over a long session.
	bind.Redial = pool.Redial
	bind.GroupHello = pool.GroupHello()
	wgLogger := &device.Logger{
		Verbosef: func(format string, args ...any) { lg.Printf("WG-USERSPACE: "+format, args...) },
		Errorf:   func(format string, args ...any) { lg.Printf("WARN WG-USERSPACE: "+format, args...) },
	}
	wgDev := device.NewDevice(tunDev.Dev, bind, wgLogger)

	privHex, err := keyB64ToHex(cfg.WG.ClientPrivateKey)
	if err != nil {
		wgDev.Close()
		return fmt.Errorf("vk-turn-srtp: client private key: %w", err)
	}
	pubHex, err := keyB64ToHex(cfg.WG.ServerPublicKey)
	if err != nil {
		wgDev.Close()
		return fmt.Errorf("vk-turn-srtp: server public key: %w", err)
	}
	pskLine := ""
	if cfg.WG.PresharedKey != "" {
		pskHex, err := keyB64ToHex(cfg.WG.PresharedKey)
		if err != nil {
			wgDev.Close()
			return fmt.Errorf("vk-turn-srtp: preshared key: %w", err)
		}
		pskLine = "preshared_key=" + pskHex + "\n"
	}

	spec := "private_key=" + privHex + "\n" +
		"replace_peers=true\n" +
		"public_key=" + pubHex + "\n" +
		pskLine +
		"endpoint=127.0.0.1:1\n" + // bound to srtpEndpoint — value is ignored
		"persistent_keepalive_interval=25\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=0.0.0.0/1\n" +
		"allowed_ip=128.0.0.0/1\n"
	if err := wgDev.IpcSet(spec); err != nil {
		wgDev.Close()
		return fmt.Errorf("vk-turn-srtp: ipc-set: %w", err)
	}
	if err := wgDev.Up(); err != nil {
		wgDev.Close()
		return fmt.Errorf("vk-turn-srtp: wg up: %w", err)
	}
	defer wgDev.Close()
	tunOwned = false // wgDev.Close() owns the TUN now

	// ── 5. Default route through the new TUN ───────────────────────
	tunGW, _, err := net.ParseCIDR(cfg.WG.ClientAddr)
	if err != nil {
		return fmt.Errorf("vk-turn-srtp: parse tun CIDR %q: %w", cfg.WG.ClientAddr, err)
	}
	if rm != nil && tunDev.IfIndex > 0 {
		if err := rm.SetDefaultRoute(tunGW, tunDev.IfIndex); err != nil {
			return fmt.Errorf("vk-turn-srtp: set default route: %w", err)
		}
	}

	lg.Printf("vk-turn-srtp ✓ tunnel up — tun=%s addr=%s peer=%s tunnel_mtu=%d",
		tunDev.Name, cfg.WG.ClientAddr, cfg.VKTurnSRTP.PeerAddress, mtu)

	// Idle until the supervisor decides to retry / shut down.
	<-ctx.Done()
	return ctx.Err()
}

// parseVKShortID extracts the call short id from
// "https://vk.com/call/join/<id>" / "https://vk.me/join/<id>" forms.
// Returns "" if not recognised. Mirrors vkcalls' internal helper but
// kept here so we don't pull more of vkcalls' surface into wgclient.
func parseVKShortID(meetingURL string) string {
	for _, marker := range []string{"/call/join/", "/join/"} {
		if i := strings.Index(meetingURL, marker); i >= 0 {
			rest := meetingURL[i+len(marker):]
			if j := strings.IndexAny(rest, "?#/"); j >= 0 {
				rest = rest[:j]
			}
			return rest
		}
	}
	return ""
}
