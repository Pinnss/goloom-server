package session

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/pion/rtcp"
)

func sr(ssrc uint32) rtcp.Packet {
	return &rtcp.SenderReport{SSRC: ssrc, PacketCount: 1, OctetCount: 2}
}

// fakeClock lets the test move past periodicReportLogEvery without sleeping.
func newTestThrottle() (*reportThrottle, func(time.Duration)) {
	t := newReportThrottle()
	now := time.Unix(1_700_000_000, 0)
	t.now = func() time.Time { return now }
	return t, func(d time.Duration) { now = now.Add(d) }
}

func lines(buf *bytes.Buffer) []string {
	s := strings.TrimRight(buf.String(), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// The outage case: SR arrives several times a second and used to take 91% of
// the journal with it.
func TestPeriodicReportsAreThrottled(t *testing.T) {
	var buf bytes.Buffer
	lg := log.New(&buf, "", 0)
	th, advance := newTestThrottle()

	for i := 0; i < 240; i++ { // 240 reports ≈ a minute at 4/s
		logRTCPPackets(lg, "SUB-rtcp[x]", []rtcp.Packet{sr(1)}, th)
		advance(250 * time.Millisecond)
	}

	got := lines(&buf)
	if len(got) > 3 {
		t.Fatalf("240 SRs produced %d lines, want at most 3:\n%s", len(got), strings.Join(got, "\n"))
	}
	if len(got) == 0 {
		t.Fatal("throttle silenced the report entirely")
	}
	if !strings.Contains(got[0], "SR ssrc=1") {
		t.Errorf("first line lost its content: %q", got[0])
	}
}

// A throttled line must say how much it stands for, or the counters read as if
// the stream had gone quiet.
func TestThrottledLineReportsWhatItSuppressed(t *testing.T) {
	var buf bytes.Buffer
	lg := log.New(&buf, "", 0)
	th, advance := newTestThrottle()

	logRTCPPackets(lg, "l", []rtcp.Packet{sr(1)}, th) // logged
	for i := 0; i < 5; i++ {
		logRTCPPackets(lg, "l", []rtcp.Packet{sr(1)}, th) // suppressed
	}
	advance(periodicReportLogEvery)
	logRTCPPackets(lg, "l", []rtcp.Packet{sr(1)}, th) // logged again

	got := lines(&buf)
	if len(got) != 2 {
		t.Fatalf("got %d lines, want 2:\n%s", len(got), strings.Join(got, "\n"))
	}
	if strings.Contains(got[0], "suppressed") {
		t.Errorf("first line claims suppression: %q", got[0])
	}
	if !strings.Contains(got[1], "(+5 suppressed)") {
		t.Errorf("second line should account for the 5 dropped reports: %q", got[1])
	}
}

// Events are what one debugs with. They are rare and must never be withheld.
func TestEventFeedbackIsNeverThrottled(t *testing.T) {
	var buf bytes.Buffer
	lg := log.New(&buf, "", 0)
	th, _ := newTestThrottle()

	for i := 0; i < 20; i++ {
		logRTCPPackets(lg, "l", []rtcp.Packet{
			&rtcp.PictureLossIndication{MediaSSRC: 7, SenderSSRC: 8},
			&rtcp.TransportLayerNack{MediaSSRC: 7, SenderSSRC: 8},
			&rtcp.FullIntraRequest{FIR: []rtcp.FIREntry{{SSRC: 7}}},
		}, th)
	}

	got := strings.Join(lines(&buf), "\n")
	for _, kind := range []string{"PLI", "NACK", "FIR"} {
		if n := strings.Count(got, kind); n != 20 {
			t.Errorf("%s logged %d times, want all 20", kind, n)
		}
	}
}

// Each kind gets its own budget; a flood of SR must not hide a REMB change.
func TestThrottleIsPerPacketKind(t *testing.T) {
	var buf bytes.Buffer
	lg := log.New(&buf, "", 0)
	th, _ := newTestThrottle()

	logRTCPPackets(lg, "l", []rtcp.Packet{sr(1)}, th)
	logRTCPPackets(lg, "l", []rtcp.Packet{
		&rtcp.ReceiverEstimatedMaximumBitrate{Bitrate: 2e6, SSRCs: []uint32{1}},
		&rtcp.ReceiverReport{Reports: []rtcp.ReceptionReport{{SSRC: 1}}},
		sr(1),
	}, th)

	got := strings.Join(lines(&buf), "\n")
	for _, kind := range []string{"SR", "REMB", "RR"} {
		if !strings.Contains(got, kind) {
			t.Errorf("%s never reached the log: %q", kind, got)
		}
	}
	if n := strings.Count(got, "SR ssrc="); n != 1 {
		t.Errorf("SR logged %d times, want 1 (the second was inside the window)", n)
	}
}

// A multi-block RR is one packet: letting the later blocks through on the
// strength of the first resetting the timer would defeat the throttle.
func TestMultiBlockReceiverReportCountsAsOneDecision(t *testing.T) {
	var buf bytes.Buffer
	lg := log.New(&buf, "", 0)
	th, _ := newTestThrottle()

	rr := &rtcp.ReceiverReport{Reports: []rtcp.ReceptionReport{{SSRC: 1}, {SSRC: 2}, {SSRC: 3}}}
	logRTCPPackets(lg, "l", []rtcp.Packet{rr}, th)
	logRTCPPackets(lg, "l", []rtcp.Packet{rr}, th)

	if n := strings.Count(strings.Join(lines(&buf), "\n"), "RR ssrc="); n != 3 {
		t.Errorf("got %d RR lines, want 3 (one packet's blocks, the second packet throttled)", n)
	}
}

// Nil keeps full verbosity, so ad-hoc callers and debugging are unaffected.
func TestNilThrottleLogsEverything(t *testing.T) {
	var buf bytes.Buffer
	lg := log.New(&buf, "", 0)

	for i := 0; i < 10; i++ {
		logRTCPPackets(lg, "l", []rtcp.Packet{sr(1)}, nil)
	}

	if n := len(lines(&buf)); n != 10 {
		t.Errorf("got %d lines, want all 10", n)
	}
}
