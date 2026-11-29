package ackhandler

import (
	"time"

	"github.com/olicesx/quic-go/congestion"
	cgInternal "github.com/olicesx/quic-go/internal/congestion"
	"github.com/olicesx/quic-go/internal/protocol"
)

var (
	_ cgInternal.SendAlgorithmEx             = &ccAdapter{}
	_ cgInternal.SendAlgorithmWithDebugInfos = &ccAdapter{}
)

type ccAdapter struct {
	CC congestion.CongestionControl
}

func (a *ccAdapter) TimeUntilSend(bytesInFlight protocol.ByteCount) time.Time {
	return a.CC.TimeUntilSend(congestion.ByteCount(bytesInFlight))
}

func (a *ccAdapter) HasPacingBudget(now time.Time) bool {
	return a.CC.HasPacingBudget(now)
}

func (a *ccAdapter) OnPacketSent(sentTime time.Time, bytesInFlight protocol.ByteCount, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool) {
	a.CC.OnPacketSent(sentTime, congestion.ByteCount(bytesInFlight), congestion.PacketNumber(packetNumber), congestion.ByteCount(bytes), isRetransmittable)
}

func (a *ccAdapter) CanSend(bytesInFlight protocol.ByteCount) bool {
	return a.CC.CanSend(congestion.ByteCount(bytesInFlight))
}

func (a *ccAdapter) MaybeExitSlowStart() {
	a.CC.MaybeExitSlowStart()
}

func (a *ccAdapter) OnPacketAcked(number protocol.PacketNumber, ackedBytes protocol.ByteCount, priorInFlight protocol.ByteCount, eventTime time.Time) {
	a.CC.OnPacketAcked(congestion.PacketNumber(number), congestion.ByteCount(ackedBytes), congestion.ByteCount(priorInFlight), eventTime)
}

func (a *ccAdapter) OnCongestionEvent(number protocol.PacketNumber, lostBytes protocol.ByteCount, priorInFlight protocol.ByteCount) {
	a.CC.OnCongestionEvent(congestion.PacketNumber(number), congestion.ByteCount(lostBytes), congestion.ByteCount(priorInFlight))
}

func (a *ccAdapter) OnCongestionEventEx(priorInFlight protocol.ByteCount, eventTime time.Time, ackedPackets []congestion.AckedPacketInfo, lostPackets []congestion.LostPacketInfo) {
	a.CC.OnCongestionEventEx(congestion.ByteCount(priorInFlight), eventTime, ackedPackets, lostPackets)
}

func (a *ccAdapter) OnRetransmissionTimeout(packetsRetransmitted bool) {
	a.CC.OnRetransmissionTimeout(packetsRetransmitted)
}

func (a *ccAdapter) SetMaxDatagramSize(size protocol.ByteCount) {
	a.CC.SetMaxDatagramSize(congestion.ByteCount(size))
}

func (a *ccAdapter) InSlowStart() bool {
	return a.CC.InSlowStart()
}

func (a *ccAdapter) InRecovery() bool {
	return a.CC.InRecovery()
}

func (a *ccAdapter) GetCongestionWindow() protocol.ByteCount {
	return protocol.ByteCount(a.CC.GetCongestionWindow())
}

func (a *ccAdapter) SetApplicationLimited(limited bool) {
	if cc, ok := a.CC.(congestion.ApplicationLimitedController); ok {
		cc.SetApplicationLimited(limited)
	}
}

func (a *ccAdapter) OnPacketSentDetail(sentTime time.Time, bytesInFlight protocol.ByteCount, space congestion.PacketSpace, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool) bool {
	if cc, ok := a.CC.(congestion.PacketSentDetailObserver); ok {
		cc.OnPacketSentDetail(sentTime, congestion.ByteCount(bytesInFlight), space, congestion.PacketNumber(packetNumber), congestion.ByteCount(bytes), isRetransmittable)
		return true
	}
	return false
}

func (a *ccAdapter) OnCongestionEventDetail(event *congestion.CongestionEventDetail) bool {
	if cc, ok := a.CC.(congestion.DetailedCongestionObserver); ok {
		cc.OnCongestionEventDetail(event)
		return true
	}
	return false
}

func (a *ccAdapter) OnPacketNeutered(number congestion.PacketNumber) {
	if cc, ok := a.CC.(congestion.PacketNeuterObserver); ok {
		cc.OnPacketNeutered(number)
	}
}
