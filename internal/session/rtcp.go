package session

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/webrtc/v4"
)

// periodicReportLogEvery bounds how often the PERIODIC RTCP reports (SR, RR,
// REMB, TWCC) reach the log. Those carry a counter, not an event, and arrive
// several times per second per track — enough to crowd everything else out of
// journald. On the test host they were 480 of every 528 lines and held journal
// retention down to ~23 h, so the boot logs needed to diagnose a real outage
// on 2026-10-16 had already rotated away. Event-shaped feedback (PLI, FIR,
// NACK) is never throttled; it is rare and it is what one actually debugs with.
const periodicReportLogEvery = 30 * time.Second

// reportThrottle holds one timestamp and suppression counter per packet kind.
// Each RTCP read loop owns its own instance and touches it from that loop's
// goroutine only, so it needs no locking — do not share one across goroutines.
// A nil *reportThrottle throttles nothing, which keeps every other caller (and
// ad-hoc debugging) at full verbosity.
type reportThrottle struct {
	now        func() time.Time
	last       map[string]time.Time
	suppressed map[string]int
}

func newReportThrottle() *reportThrottle {
	return &reportThrottle{
		now:        time.Now,
		last:       make(map[string]time.Time),
		suppressed: make(map[string]int),
	}
}

// allow reports whether kind may be logged now and, when it may, how many of
// that kind were dropped since the last line.
func (t *reportThrottle) allow(kind string) (bool, int) {
	if t == nil {
		return true, 0
	}
	now := t.now()
	if prev, ok := t.last[kind]; ok && now.Sub(prev) < periodicReportLogEvery {
		t.suppressed[kind]++
		return false, 0
	}
	n := t.suppressed[kind]
	t.suppressed[kind] = 0
	t.last[kind] = now
	return true, n
}

// suppressedNote renders allow's count so a throttled line still says how much
// it stands for.
func suppressedNote(n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf(" (+%d suppressed)", n)
}

// startRTCPLoop reads RTCP from every RTPSender on the supplied PC. SFU
// feedback like PLI / FIR / REMB lands here for our publisher track. Returns
// immediately; per-sender goroutines run until ctx is done.
//
// onPLI is called (in the read goroutine) whenever a PLI or FIR arrives on
// the video sender — caller should respond by pushing a fresh keyframe down
// the same track ASAP so the SFU stops dropping our frames.
// onTWCC, when non-nil, is invoked for every TransportLayerCC feedback packet
// with (delivered, lost) packet counts from that window — the closed-loop
// signal a congestion controller consumes to pace the sender.
func StartRTCPLoop(ctx context.Context, lg *log.Logger, tag string, pc *webrtc.PeerConnection, onPLI func(), onTWCC func(delivered, lost int)) {
	for _, sender := range pc.GetSenders() {
		s := sender
		track := s.Track()
		label := tag
		isVideo := false
		if track != nil {
			label = fmt.Sprintf("%s[%s]", tag, track.Kind())
			isVideo = track.Kind() == webrtc.RTPCodecTypeVideo
		}
		go runRTCPSenderLoop(ctx, lg, label, s, isVideo, onPLI, onTWCC)
	}
}

func runRTCPSenderLoop(ctx context.Context, lg *log.Logger, label string, s *webrtc.RTPSender, isVideo bool, onPLI func(), onTWCC func(delivered, lost int)) {
	throttle := newReportThrottle()
	for {
		if ctx.Err() != nil {
			return
		}
		pkts, _, err := s.ReadRTCP()
		if err != nil {
			lg.Printf("%s read end: %v", label, err)
			return
		}
		logRTCPPackets(lg, label, pkts, throttle)
		for _, pkt := range pkts {
			switch p := pkt.(type) {
			case *rtcp.PictureLossIndication, *rtcp.FullIntraRequest:
				if isVideo && onPLI != nil {
					onPLI()
				}
			case *rtcp.TransportLayerCC:
				if onTWCC != nil {
					delivered := len(p.RecvDeltas)
					lost := int(p.PacketStatusCount) - delivered
					if lost < 0 {
						lost = 0
					}
					onTWCC(delivered, lost)
				}
			}
		}
	}
}

// startRTPRecvRTCPLoop reads RTCP for one *webrtc.RTPReceiver (i.e., for one
// remote track on the subscriber PC). Pion exposes SR / RR / SDES from the
// SFU here.
func startRTPRecvRTCPLoop(ctx context.Context, lg *log.Logger, label string, r *webrtc.RTPReceiver) {
	go func() {
		throttle := newReportThrottle()
		for {
			if ctx.Err() != nil {
				return
			}
			pkts, _, err := r.ReadRTCP()
			if err != nil {
				lg.Printf("%s read end: %v", label, err)
				return
			}
			logRTCPPackets(lg, label, pkts, throttle)
		}
	}()
}

// logRTCPPackets emits one log line per packet, focusing on the types we
// actually care about for diagnosing SFU behaviour. Periodic reports are rate
// limited through throttle (nil = log everything); see [periodicReportLogEvery].
func logRTCPPackets(lg *log.Logger, label string, pkts []rtcp.Packet, throttle *reportThrottle) {
	for _, pkt := range pkts {
		switch p := pkt.(type) {
		case *rtcp.PictureLossIndication:
			lg.Printf("%s PLI ssrc_media=%d sender=%d", label, p.MediaSSRC, p.SenderSSRC)
		case *rtcp.FullIntraRequest:
			fmts := make([]string, 0, len(p.FIR))
			for _, e := range p.FIR {
				fmts = append(fmts, fmt.Sprintf("ssrc=%d seq=%d", e.SSRC, e.SequenceNumber))
			}
			lg.Printf("%s FIR %s", label, strings.Join(fmts, ", "))
		case *rtcp.ReceiverEstimatedMaximumBitrate:
			if ok, n := throttle.allow("REMB"); ok {
				lg.Printf("%s REMB %.2f Mbps over %d ssrcs%s", label, p.Bitrate/1e6, len(p.SSRCs), suppressedNote(n))
			}
		case *rtcp.TransportLayerNack:
			lg.Printf("%s NACK media=%d sender=%d nacks=%d", label, p.MediaSSRC, p.SenderSSRC, len(p.Nacks))
		case *rtcp.SenderReport:
			if ok, n := throttle.allow("SR"); ok {
				lg.Printf("%s SR ssrc=%d packets=%d octets=%d%s", label, p.SSRC, p.PacketCount, p.OctetCount, suppressedNote(n))
			}
		case *rtcp.ReceiverReport:
			// One line per report block, but one throttle decision per packet:
			// otherwise a multi-block RR would let the second block through on
			// the strength of the first having just reset the timer.
			if ok, n := throttle.allow("RR"); ok {
				for _, rep := range p.Reports {
					lg.Printf("%s RR ssrc=%d lost_total=%d frac_lost=%d jitter=%d%s",
						label, rep.SSRC, rep.TotalLost, rep.FractionLost, rep.Jitter, suppressedNote(n))
				}
			}
		case *rtcp.TransportLayerCC:
			// TWCC feedback from the SFU — the missing closed-loop signal a
			// congestion controller would consume. delivered = packets with a
			// recv-delta; lost ≈ status_count − delivered. Diagnostic only
			// (2026-06-25): confirms the SFU echoes transport-cc and quantifies
			// real loss before any rate-control work (see throughput memo).
			delivered := len(p.RecvDeltas)
			lost := int(p.PacketStatusCount) - delivered
			if ok, n := throttle.allow("TWCC"); ok {
				lg.Printf("%s TWCC base_seq=%d status_count=%d delivered=%d lost=%d fb_pkt=%d%s",
					label, p.BaseSequenceNumber, p.PacketStatusCount, delivered, lost, p.FbPktCount, suppressedNote(n))
			}
		case *rtcp.SourceDescription:
			// noisy and uninteresting; ignore
		default:
			lg.Printf("%s %T", label, pkt)
		}
	}
}

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
