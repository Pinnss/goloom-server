// TURN allocation helper for the SRTP client path.
//
// We use pion/turn/v5 in client mode: dial a UDP connection to one of
// the VK TURN nodes, authenticate with the long-term username/password
// pair obtained from the VK Calls anonymous-auth flow, allocate a
// relayed transport address, and hand the resulting net.PacketConn
// back to the caller (who will wrap it with vkturnsrtp.Client).
//
// The packet flow once allocated:
//
//   client send: relayConn.WriteTo(payload, peerAddr)
//                  → wraps in TURN ChannelData / SendIndication
//                  → UDP datagram out to the VK TURN node
//                  → relay forwards plaintext to peerAddr (our server)
//
//   client recv: relayConn.ReadFrom(buf)
//                  → reads UDP from the VK TURN node
//                  → unwraps TURN ChannelData
//                  → returns the inner payload + source addr
//
// peerAddr in the goloom case is the goloom server's
// vk-turn-srtp listener (host:port from the inbound spec).

package wgclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v3"
	"github.com/pion/turn/v5"
)

// ErrPeerRefused reports that the relay allocated, then REFUSED the
// permission for our peer — it answered CreatePermission with an error,
// usually in milliseconds.
//
// It is worth its own error because it is a verdict on the RELAY, not on the
// network and not on the credential: the relay will not forward to the goloom
// server, whatever we retry. Before this existed [AllocateTURN] discarded the
// error entirely, so the refusal surfaced fifteen seconds later as a DTLS
// handshake timeout, indistinguishable from a server that was merely slow —
// and the slot, pinned to that one relay for life, met it again on every
// redial. On the Android VK-inbound path, where VK names two relays, that cost
// every slot that happened to land on the refusing one.
//
// The relay is marked on it at once (relayhealth.go): nobody but the relay
// decides this, so the fact needs no witness from a second relay.
var ErrPeerRefused = errors.New("TURN relay refused the permission for our peer")

// permissionErrorResponse is pion's text for an error-class answer to
// CreatePermission that carries NO ERROR-CODE attribute — pion/stun renders a
// message type as "<method> <class>", and the client returns
// fmt.Errorf("%s", res.Type) when the code attribute is missing or unreadable
// (pinned against pion/turn v5.0.3 internal/client/udp_conn.go
// CreatePermissions and pion/stun v3.1.2 MessageType.String). A coded refusal
// comes back typed instead, and is matched as such below.
const permissionErrorResponse = "CreatePermission error response"

// IsPeerRefused reports whether err is a relay refusing a permission for our
// peer, as opposed to any other TURN failure.
//
// NARROW on purpose. 403 Forbidden is the server's policy on this peer
// (RFC 5766 §9) and an error response with no code at all is pion's own
// permission handler turning the peer down — both are verdicts on the relay.
// Everything else is deliberately NOT one:
//
//   - 400 Bad Request and 437 Allocation Mismatch mean "no allocation for
//     this 5-tuple" on a VK relay — a changed NAT mapping, an event of the
//     path rather than of the relay;
//   - 401 Unauthorized and 438 Stale Nonce are the credential's business;
//   - 486 Allocation Quota Reached is the identity at its ceiling
//     ([ErrTURNQuota]) and says nothing about whether this relay can reach
//     our peer.
//
// A 403 on the PERMISSION is not an auth failure either: the same credential
// made the allocation a moment earlier, so re-minting it would buy the same
// refusal on the next attempt.
func IsPeerRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrPeerRefused) {
		return true
	}
	var te *stun.TurnError
	if errors.As(err, &te) {
		return te.StunMessageType.Method == stun.MethodCreatePermission &&
			te.StunMessageType.Class == stun.ClassErrorResponse &&
			te.ErrorCodeAttr.Code == stun.CodeForbidden
	}
	// The uncoded case has no type to match on, only pion's text. Read what
	// follows it, so a coded error that reaches us as a string — a future pion
	// that stops returning the typed value — is still judged by its code
	// rather than swept in wholesale.
	msg := err.Error()
	i := strings.Index(msg, permissionErrorResponse)
	if i < 0 {
		return false
	}
	rest := msg[i+len(permissionErrorResponse):]
	if !strings.HasPrefix(rest, " (error ") {
		return true
	}
	return strings.HasPrefix(rest, " (error 403:")
}

// TURNAllocation owns the underlying TURN client + the conn it runs
// over (UDP or TCP, see TURNCreds.UseTCP). Closing it tears both
// down in the right order.
type TURNAllocation struct {
	client    *turn.Client
	relay     net.PacketConn
	udpConn   *net.UDPConn // non-nil when control channel is UDP
	tcpConn   net.Conn     // non-nil when control channel is TCP
	peerAddr  *net.UDPAddr
	closeOnce sync.Once
}

// PeerAddr is the resolved goloom-server address that wrapped
// senders should target via relay.WriteTo.
func (a *TURNAllocation) PeerAddr() *net.UDPAddr { return a.peerAddr }

// Relay is the TURN-relayed net.PacketConn. Reads return packets
// already de-framed (no ChannelData header); writes need a
// destination addr — typically [PeerAddr] for the production path.
func (a *TURNAllocation) Relay() net.PacketConn { return a.relay }

func (a *TURNAllocation) Close() {
	a.closeOnce.Do(func() {
		if a.relay != nil {
			_ = a.relay.Close()
		}
		if a.client != nil {
			a.client.Close()
		}
		if a.udpConn != nil {
			_ = a.udpConn.Close()
		}
		if a.tcpConn != nil {
			_ = a.tcpConn.Close()
		}
	})
}

// TURNCreds is the long-term auth bundle returned by VK's
// calls.getAnonymousToken + joinConversationByLink chain.
//
// UseTCP selects the iOS↔TURN-relay control transport. TCP is the
// anton48 build128+ default and is strongly recommended: empirically
// VK applies a per-credential allocation-rate throttle that hits
// 36-58% of UDP allocate attempts but ~0% on TCP (introduced
// 2026-05-18). UDP path is kept as an escape hatch for networks
// that block TCP-to-relay altogether.
type TURNCreds struct {
	Username string
	Password string
	UseTCP   bool
}

// AllocateTURN dials turnAddr, runs the TURN ALLOCATE handshake using
// creds, and returns a handle whose Relay() can be wrapped by
// vkturnsrtp.Client. peerAddrStr is resolved up front so wrappers
// downstream don't have to.
//
// ctx bounds the dial + handshake setup; once the returned handle
// is in hand, its lifetime is decoupled from ctx (call Close()).
//
// Transport (UDP vs TCP) is taken from creds.UseTCP.
func AllocateTURN(ctx context.Context, turnAddr, peerAddrStr string, creds TURNCreds) (*TURNAllocation, error) {
	turnUDP, err := net.ResolveUDPAddr("udp", turnAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve TURN %s: %w", turnAddr, err)
	}
	peerUDP, err := net.ResolveUDPAddr("udp", peerAddrStr)
	if err != nil {
		return nil, fmt.Errorf("resolve peer %s: %w", peerAddrStr, err)
	}

	var (
		conn    net.PacketConn
		udpConn *net.UDPConn
		tcpConn net.Conn
	)
	if creds.UseTCP {
		// TCP control channel. pion/turn ships turn.NewSTUNConn to
		// adapt a TCP connection into a net.PacketConn so the same
		// client.Allocate flow works on either transport.
		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		raw, dialErr := (&net.Dialer{}).DialContext(dialCtx, "tcp", turnAddr)
		cancel()
		if dialErr != nil {
			return nil, fmt.Errorf("dial TURN TCP %s: %w", turnAddr, dialErr)
		}
		tcpConn = raw
		conn = turn.NewSTUNConn(raw)
	} else {
		// UDP control channel. DialUDP so the OS picks a source port;
		// connectedUDPConn ignores per-write destination since the
		// underlying socket is already pinned to turnAddr. Matches
		// anton48's connectedUDPConn pattern.
		raw, dialErr := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "udp", turnAddr)
		if dialErr != nil {
			return nil, fmt.Errorf("dial TURN UDP %s: %w", turnAddr, dialErr)
		}
		uc, ok := raw.(*net.UDPConn)
		if !ok {
			_ = raw.Close()
			return nil, fmt.Errorf("dial returned non-UDPConn %T", raw)
		}
		udpConn = uc
		conn = &connectedUDPConn{UDPConn: uc, turnAddr: turnUDP}
	}

	cfg := &turn.ClientConfig{
		STUNServerAddr: turnAddr,
		TURNServerAddr: turnAddr,
		Conn:           conn,
		Username:       creds.Username,
		Password:       creds.Password,
		Realm:          "",
		LoggerFactory:  &logging.DefaultLoggerFactory{Writer: discardLogWriter{}},
	}

	closeUnderlay := func() {
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if tcpConn != nil {
			_ = tcpConn.Close()
		}
	}

	client, err := turn.NewClient(cfg)
	if err != nil {
		closeUnderlay()
		return nil, fmt.Errorf("turn.NewClient: %w", err)
	}
	if err := client.Listen(); err != nil {
		client.Close()
		closeUnderlay()
		return nil, fmt.Errorf("turn client Listen: %w", err)
	}

	relayConn, err := client.Allocate()
	if err != nil {
		client.Close()
		closeUnderlay()
		return nil, fmt.Errorf("turn Allocate: %w", err)
	}

	// CreatePermission for the peer so the TURN relay forwards inbound
	// packets from peerAddr back to us. pion/turn does this automatically on
	// first WriteTo, but we do it eagerly to fail fast (and to populate the
	// relay's permission table before the DTLS handshake's first ClientHello).
	//
	// Its error is READ, which it was not until now. pion returns the
	// CreatePermission failure straight out of WriteTo, so a relay that will
	// not forward to the goloom server says so here, in milliseconds — and
	// discarding that turned a knowable fact into a fifteen-second handshake
	// timeout on every redial of a slot that could never work. A refusal
	// comes back wrapped in [ErrPeerRefused] so the pool can mark the relay
	// and move the slot; any other write error is left alone, because an
	// allocation that is otherwise healthy should not be thrown away over one
	// probe datagram the relay may simply have dropped.
	if err := relayConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err == nil {
		if _, err := relayConn.WriteTo([]byte{0}, peerUDP); IsPeerRefused(err) {
			_ = relayConn.Close()
			client.Close()
			closeUnderlay()
			return nil, fmt.Errorf("%w: %s refused %s: %v", ErrPeerRefused, turnAddr, peerAddrStr, err)
		}
	}

	return &TURNAllocation{
		client:   client,
		relay:    relayConn,
		udpConn:  udpConn,
		tcpConn:  tcpConn,
		peerAddr: peerUDP,
	}, nil
}

// connectedUDPConn adapts a connected *net.UDPConn (from DialUDP) to
// net.PacketConn by ignoring the per-write destination addr (the
// connection's already pinned to one). Mirrors the anton48
// connectedUDPConn pattern used in their proxy.runTURN.
type connectedUDPConn struct {
	*net.UDPConn
	turnAddr *net.UDPAddr
}

func (c *connectedUDPConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.UDPConn.Write(b)
}

func (c *connectedUDPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.UDPConn.Read(b)
	return n, c.turnAddr, err
}

// discardLogWriter silences pion's verbose TURN-client chatter. We
// surface failures via the typed errors above; line-noise
// "Authentication failed (X-Pion-Diag-Id ...)" would just fill the
// goloom log without adding signal.
type discardLogWriter struct{}

func (discardLogWriter) Write(p []byte) (int, error) { return len(p), nil }
