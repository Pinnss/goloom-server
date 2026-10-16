package vkturnsrtp

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

// The exact shape the pump sees: the kernel answers a datagram sent to a
// closed loopback port with ICMP port-unreachable, which surfaces on the next
// read of a connected UDP socket.
func refusedReadError() error {
	return &net.OpError{
		Op:     "read",
		Net:    "udp",
		Source: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40457},
		Addr:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51901},
		Err:    &os.SyscallError{Syscall: "recvfrom", Err: syscall.ECONNREFUSED},
	}
}

func TestWGHopHintNamesADownInterface(t *testing.T) {
	err := wgHopHint(refusedReadError())
	if err == nil {
		t.Fatal("hint swallowed the error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "DOWN") || !strings.Contains(msg, "wg-quick@") {
		t.Errorf("hint does not point at the interface: %q", msg)
	}
	if !strings.Contains(msg, "51901") {
		t.Errorf("hint dropped the original error, so the port is gone: %q", msg)
	}
	// Callers (and tests) must still be able to classify it.
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Error("hint broke the error chain")
	}
}

func TestWGHopHintLeavesOtherErrorsAlone(t *testing.T) {
	for _, err := range []error{
		io.EOF,
		net.ErrClosed,
		&net.OpError{Op: "read", Err: &os.SyscallError{Syscall: "recvfrom", Err: syscall.ECONNRESET}},
		errors.New("something else"),
	} {
		if got := wgHopHint(err); got != err {
			t.Errorf("wgHopHint(%v) rewrote an unrelated error to %v", err, got)
		}
	}
}

func TestWGHopHintTolerantOfNil(t *testing.T) {
	if got := wgHopHint(nil); got != nil {
		t.Errorf("wgHopHint(nil) = %v, want nil", got)
	}
}

// refusingWGConn fails every write the way a connected UDP socket does once the
// kernel has latched an ICMP port-unreachable into sk_err.
type refusingWGConn struct{ scriptedWGConn }

func (c *refusingWGConn) Write([]byte) (int, error) {
	return 0, &net.OpError{
		Op:   "write",
		Net:  "udp",
		Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51901},
		Err:  &os.SyscallError{Syscall: "write", Err: syscall.ECONNREFUSED},
	}
}

// The uplink write is the operation that actually repeats while the interface
// is down — the session loop logs it and returns, per session — so it must
// carry the hint too, not just the downlink read.
func TestWriteUplinkHintsADownInterface(t *testing.T) {
	g := &connGroup{wgConn: &refusingWGConn{}}

	err := g.writeUplink([]byte("handshake initiation"))
	if err == nil {
		t.Fatal("expected the refused write to surface")
	}
	if !strings.Contains(err.Error(), "DOWN") {
		t.Errorf("uplink write error carries no hint: %q", err)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Error("hint broke the error chain on the write path")
	}
}

// The success path must stay untouched: writeUplink is on the hot path for
// every uplink datagram.
func TestWriteUplinkPassesSuccessThrough(t *testing.T) {
	g := &connGroup{wgConn: &scriptedWGConn{}}

	if err := g.writeUplink([]byte("x")); err != nil {
		t.Errorf("writeUplink on a healthy socket returned %v", err)
	}
}
