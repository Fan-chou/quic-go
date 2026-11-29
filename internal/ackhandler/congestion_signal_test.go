package ackhandler

import (
	"testing"
	"time"

	congestionExt "github.com/olicesx/quic-go/congestion"
	"github.com/olicesx/quic-go/internal/protocol"
	"github.com/olicesx/quic-go/internal/utils"
	"github.com/olicesx/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

type recordedSend struct {
	space         congestionExt.PacketSpace
	pn            congestionExt.PacketNumber
	bytes         congestionExt.ByteCount
	bytesInFlight congestionExt.ByteCount
}

type recordedEvent struct {
	space           congestionExt.PacketSpace
	priorInFlight   congestionExt.ByteCount
	currentInFlight congestionExt.ByteCount
	leastUnacked    congestionExt.PacketNumber
	acked           []congestionExt.AckedPacketInfo
	lost            []congestionExt.LostPacketInfo
	ecn             congestionExt.ECNDelta
	isLossTimeout   bool
}

type detailedRecordingCC struct {
	sends       []recordedSend
	events      []recordedEvent
	neutered    []congestionExt.PacketNumber
	maxDatagram congestionExt.ByteCount
	exCalls     int
}

func (c *detailedRecordingCC) SetRTTStatsProvider(congestionExt.RTTStatsProvider) {}
func (c *detailedRecordingCC) TimeUntilSend(congestionExt.ByteCount) time.Time    { return time.Time{} }
func (c *detailedRecordingCC) HasPacingBudget(time.Time) bool                     { return true }
func (c *detailedRecordingCC) OnPacketSent(time.Time, congestionExt.ByteCount, congestionExt.PacketNumber, congestionExt.ByteCount, bool) {
}
func (c *detailedRecordingCC) OnPacketSentDetail(_ time.Time, bytesInFlight congestionExt.ByteCount, space congestionExt.PacketSpace, pn congestionExt.PacketNumber, bytes congestionExt.ByteCount, _ bool) {
	c.sends = append(c.sends, recordedSend{
		space:         space,
		pn:            pn,
		bytes:         bytes,
		bytesInFlight: bytesInFlight,
	})
}
func (c *detailedRecordingCC) CanSend(congestionExt.ByteCount) bool { return true }
func (c *detailedRecordingCC) MaybeExitSlowStart()                  {}
func (c *detailedRecordingCC) OnPacketAcked(congestionExt.PacketNumber, congestionExt.ByteCount, congestionExt.ByteCount, time.Time) {
}
func (c *detailedRecordingCC) OnCongestionEvent(congestionExt.PacketNumber, congestionExt.ByteCount, congestionExt.ByteCount) {
}
func (c *detailedRecordingCC) OnCongestionEventEx(congestionExt.ByteCount, time.Time, []congestionExt.AckedPacketInfo, []congestionExt.LostPacketInfo) {
	c.exCalls++
}
func (c *detailedRecordingCC) OnCongestionEventDetail(ev *congestionExt.CongestionEventDetail) {
	acked := append([]congestionExt.AckedPacketInfo(nil), ev.AckedPackets...)
	lost := append([]congestionExt.LostPacketInfo(nil), ev.LostPackets...)
	c.events = append(c.events, recordedEvent{
		space:           ev.Space,
		priorInFlight:   ev.PriorInFlight,
		currentInFlight: ev.CurrentInFlight,
		leastUnacked:    ev.LeastUnacked,
		acked:           acked,
		lost:            lost,
		ecn:             ev.ECN,
		isLossTimeout:   ev.IsLossTimeout,
	})
}
func (c *detailedRecordingCC) OnPacketNeutered(pn congestionExt.PacketNumber) {
	c.neutered = append(c.neutered, pn)
}
func (c *detailedRecordingCC) OnRetransmissionTimeout(bool) {}
func (c *detailedRecordingCC) SetMaxDatagramSize(s congestionExt.ByteCount) {
	c.maxDatagram = s
}
func (c *detailedRecordingCC) InSlowStart() bool                          { return false }
func (c *detailedRecordingCC) InRecovery() bool                           { return false }
func (c *detailedRecordingCC) GetCongestionWindow() congestionExt.ByteCount { return 1 << 20 }

type legacyExRecordingCC struct {
	exCalls     int
	lastLostLen int
}

func (c *legacyExRecordingCC) SetRTTStatsProvider(congestionExt.RTTStatsProvider) {}
func (c *legacyExRecordingCC) TimeUntilSend(congestionExt.ByteCount) time.Time    { return time.Time{} }
func (c *legacyExRecordingCC) HasPacingBudget(time.Time) bool                     { return true }
func (c *legacyExRecordingCC) OnPacketSent(time.Time, congestionExt.ByteCount, congestionExt.PacketNumber, congestionExt.ByteCount, bool) {
}
func (c *legacyExRecordingCC) CanSend(congestionExt.ByteCount) bool { return true }
func (c *legacyExRecordingCC) MaybeExitSlowStart()                  {}
func (c *legacyExRecordingCC) OnPacketAcked(congestionExt.PacketNumber, congestionExt.ByteCount, congestionExt.ByteCount, time.Time) {
}
func (c *legacyExRecordingCC) OnCongestionEvent(congestionExt.PacketNumber, congestionExt.ByteCount, congestionExt.ByteCount) {
}
func (c *legacyExRecordingCC) OnCongestionEventEx(_ congestionExt.ByteCount, _ time.Time, _ []congestionExt.AckedPacketInfo, lost []congestionExt.LostPacketInfo) {
	c.exCalls++
	c.lastLostLen = len(lost)
}
func (c *legacyExRecordingCC) OnRetransmissionTimeout(bool)              {}
func (c *legacyExRecordingCC) SetMaxDatagramSize(congestionExt.ByteCount) {}
func (c *legacyExRecordingCC) InSlowStart() bool                         { return false }
func (c *legacyExRecordingCC) InRecovery() bool                          { return false }
func (c *legacyExRecordingCC) GetCongestionWindow() congestionExt.ByteCount {
	return 1 << 20
}

func TestLossTimeoutDispatchesDetailedAndLegacyCongestionEvents(t *testing.T) {
	run := func(t *testing.T, detailed bool) {
		var rttStats utils.RTTStats
		rttStats.UpdateRTT(40*time.Millisecond, 0)
		h := newSentPacketHandler(0, 1200, &rttStats, true, false, protocol.PerspectiveClient, nil, utils.DefaultLogger)
		var detailCC *detailedRecordingCC
		var legacyCC *legacyExRecordingCC
		if detailed {
			detailCC = &detailedRecordingCC{}
			h.SetCongestionControl(detailCC)
		} else {
			legacyCC = &legacyExRecordingCC{}
			h.SetCongestionControl(legacyCC)
		}

		var packets packetTracker
		now := time.Now()
		pn0 := h.PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacket(now, pn0, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn0)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false)
		pn1 := h.PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacket(now.Add(time.Millisecond), pn1, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn1)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false)

		// Acknowledge only pn1 so pn0 (age 41ms < 9/8 * 40ms = 45ms) arms the time-based loss timer.
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn1)}, protocol.Encryption1RTT, now.Add(41*time.Millisecond))
		require.NoError(t, err)

		lossTimer := h.GetLossDetectionTimeout()
		require.False(t, lossTimer.IsZero())
		require.NoError(t, h.OnLossDetectionTimeout(lossTimer.Add(time.Millisecond)))

		if detailed {
			require.Len(t, detailCC.events, 2)
			ev := detailCC.events[1]
			require.True(t, ev.isLossTimeout)
			require.Empty(t, ev.acked)
			require.Len(t, ev.lost, 1)
			require.Equal(t, congestionExt.PacketNumber(pn0), ev.lost[0].PacketNumber)
			require.Equal(t, congestionExt.ByteCount(1200), ev.priorInFlight)
			require.Equal(t, congestionExt.ByteCount(0), ev.currentInFlight)
			require.Equal(t, congestionExt.InvalidPacketNumber, ev.leastUnacked)
			require.Zero(t, detailCC.exCalls)
		} else {
			require.Equal(t, 2, legacyCC.exCalls)
			require.Equal(t, 1, legacyCC.lastLostLen)
		}
	}

	t.Run("detailed", func(t *testing.T) { run(t, true) })
	t.Run("legacy", func(t *testing.T) { run(t, false) })
}

func TestMTUProbeLossIsNeuteredAndExcludedFromCongestionLoss(t *testing.T) {
	var rttStats utils.RTTStats
	rttStats.UpdateRTT(40*time.Millisecond, 0)
	h := newSentPacketHandler(0, 1200, &rttStats, true, false, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	cc := &detailedRecordingCC{}
	h.SetCongestionControl(cc)
	require.Equal(t, congestionExt.ByteCount(1200), cc.maxDatagram)

	h.SetMaxDatagramSize(1350)
	require.Equal(t, congestionExt.ByteCount(1350), cc.maxDatagram)

	// Re-installing a controller syncs the current MTU automatically.
	cc2 := &detailedRecordingCC{}
	h.SetCongestionControl(cc2)
	require.Equal(t, congestionExt.ByteCount(1350), cc2.maxDatagram)

	var packets packetTracker
	now := time.Now()
	probePN := h.PopPacketNumber(protocol.Encryption1RTT)
	h.SentPacket(now, probePN, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(probePN)}, protocol.Encryption1RTT, protocol.ECNNon, 1452, true)
	var pns []protocol.PacketNumber
	for i := 0; i < 3; i++ {
		pn := h.PopPacketNumber(protocol.Encryption1RTT)
		pns = append(pns, pn)
		h.SentPacket(now.Add(time.Duration(i+1)*time.Millisecond), pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false)
	}

	// Ack only the third normal packet so probePN hits packet-threshold loss while earlier normal packets stay unacked.
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns[2])}, protocol.Encryption1RTT, now.Add(45*time.Millisecond))
	require.NoError(t, err)

	require.Len(t, cc2.neutered, 1)
	require.Equal(t, congestionExt.PacketNumber(probePN), cc2.neutered[0])
	require.Len(t, cc2.events, 1)
	ev := cc2.events[0]
	require.Empty(t, ev.lost)
	require.Len(t, ev.acked, 1)
	require.Equal(t, congestionExt.ByteCount(2400), ev.currentInFlight)
	require.Equal(t, congestionExt.PacketNumber(pns[0]), ev.leastUnacked)
}

func TestDetailedEventReportsECNDeltaAndPacketSpaces(t *testing.T) {
	var rttStats utils.RTTStats
	h := newSentPacketHandler(0, 1200, &rttStats, true, true, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	cc := &detailedRecordingCC{}
	h.SetCongestionControl(cc)

	var packets packetTracker
	now := time.Now()
	initPN := h.PopPacketNumber(protocol.EncryptionInitial)
	h.SentPacket(now, initPN, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(initPN)}, protocol.EncryptionInitial, protocol.ECNNon, 1200, false)
	require.Equal(t, congestionExt.PacketSpaceInitial, cc.sends[0].space)

	// Send 10 ECN testing packets in 1-RTT.
	pns := make([]protocol.PacketNumber, 0, 11)
	for i := 0; i < 10; i++ {
		pn := h.PopPacketNumber(protocol.Encryption1RTT)
		pns = append(pns, pn)
		ecn := h.ECNMode(true)
		h.SentPacket(now.Add(time.Duration(i+1)*time.Millisecond), pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, protocol.Encryption1RTT, ecn, 1200, false)
	}
	require.Equal(t, congestionExt.PacketSpaceApplicationData, cc.sends[1].space)

	// Confirm ECN capability with 5 ECT0 packets and 1 CE mark.
	_, err := h.ReceivedAck(&wire.AckFrame{
		AckRanges: []wire.AckRange{{Smallest: pns[0], Largest: pns[5]}},
		ECT0:      5,
		ECNCE:     1,
	}, protocol.Encryption1RTT, now.Add(40*time.Millisecond))
	require.NoError(t, err)

	require.Len(t, cc.events, 1)
	ev := cc.events[0]
	require.Equal(t, congestionExt.PacketSpaceApplicationData, ev.space)
	require.True(t, ev.ecn.Valid)
	require.Equal(t, int64(5), ev.ecn.ECT0)
	require.Equal(t, int64(1), ev.ecn.ECNCE)
}

func TestReceivedAckReusesCongestionInfoSlices(t *testing.T) {
	var rttStats utils.RTTStats
	h := newSentPacketHandler(0, 1200, &rttStats, true, false, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	cc := &detailedRecordingCC{}
	h.SetCongestionControl(cc)

	var packets packetTracker
	now := time.Now()
	for i := 0; i < 4; i++ {
		pn := h.PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacket(now.Add(time.Duration(i)*time.Millisecond), pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false)
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, now.Add(time.Duration(i+10)*time.Millisecond))
		require.NoError(t, err)
	}
	require.Greater(t, cap(h.ackedPacketsInfo), 0)
	require.Empty(t, h.ackedPacketsInfo)
}
