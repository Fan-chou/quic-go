package congestion

import (
	"time"

	"github.com/olicesx/quic-go/internal/protocol"
)

type (
	ByteCount    protocol.ByteCount
	PacketNumber protocol.PacketNumber
)

// Expose some constants from protocol that congestion control algorithms may need.
const (
	InvalidPacketNumber        PacketNumber = -1
	InitialPacketSizeIPv4                   = protocol.InitialPacketSize
	InitialPacketSizeIPv6                   = protocol.InitialPacketSize
	MinPacingDelay                          = protocol.MinPacingDelay
	MaxPacketBufferSize                     = protocol.MaxPacketBufferSize
	MinInitialPacketSize                    = protocol.MinInitialPacketSize
	MaxCongestionWindowPackets              = protocol.MaxCongestionWindowPackets
	PacketsPerConnectionID                  = protocol.PacketsPerConnectionID
)

// PacketSpace identifies the QUIC packet number space of a sent or acknowledged packet.
type PacketSpace uint8

const (
	PacketSpaceInitial PacketSpace = iota
	PacketSpaceHandshake
	PacketSpaceApplicationData
)

type AckedPacketInfo struct {
	PacketNumber PacketNumber
	BytesAcked   ByteCount
	ReceivedTime time.Time
}

type LostPacketInfo struct {
	PacketNumber PacketNumber
	BytesLost    ByteCount
}

// ECNDelta reports newly acknowledged ECN counter increments for a validated 1-RTT path.
type ECNDelta struct {
	ECT0  int64
	ECT1  int64
	ECNCE int64
	Valid bool
}

// CongestionEventDetail carries a complete ACK or loss-timeout snapshot to
// congestion controllers that implement DetailedCongestionObserver.
type CongestionEventDetail struct {
	Space           PacketSpace
	EventTime       time.Time
	PriorInFlight   ByteCount
	CurrentInFlight ByteCount
	LeastUnacked    PacketNumber
	AckedPackets    []AckedPacketInfo
	LostPackets     []LostPacketInfo
	ECN             ECNDelta
	IsLossTimeout   bool
}

type CongestionControl interface {
	SetRTTStatsProvider(provider RTTStatsProvider)
	TimeUntilSend(bytesInFlight ByteCount) time.Time
	HasPacingBudget(now time.Time) bool
	// OnPacketSent is called after sentPacketHandler updates bytesInFlight, so
	// bytesInFlight already includes bytes when isRetransmittable is true.
	OnPacketSent(sentTime time.Time, bytesInFlight ByteCount, packetNumber PacketNumber, bytes ByteCount, isRetransmittable bool)
	CanSend(bytesInFlight ByteCount) bool
	MaybeExitSlowStart()
	OnPacketAcked(number PacketNumber, ackedBytes ByteCount, priorInFlight ByteCount, eventTime time.Time)
	OnCongestionEvent(number PacketNumber, lostBytes ByteCount, priorInFlight ByteCount)
	OnCongestionEventEx(priorInFlight ByteCount, eventTime time.Time, ackedPackets []AckedPacketInfo, lostPackets []LostPacketInfo)
	OnRetransmissionTimeout(packetsRetransmitted bool)
	SetMaxDatagramSize(size ByteCount)
	InSlowStart() bool
	InRecovery() bool
	GetCongestionWindow() ByteCount
}

// PacketSentDetailObserver optionally receives packet-space-qualified send
// notifications. bytesInFlight includes bytes when isRetransmittable is true.
type PacketSentDetailObserver interface {
	OnPacketSentDetail(sentTime time.Time, bytesInFlight ByteCount, space PacketSpace, packetNumber PacketNumber, bytes ByteCount, isRetransmittable bool)
}

// DetailedCongestionObserver optionally replaces OnCongestionEventEx with a
// richer, zero-allocation event snapshot including LeastUnacked, authoritative
// CurrentInFlight, ECN deltas, and loss-timeout events.
type DetailedCongestionObserver interface {
	OnCongestionEventDetail(event *CongestionEventDetail)
}

// PacketNeuterObserver optionally receives notifications when an application-data
// packet is removed from in-flight accounting without being acknowledged or
// declared a congestion loss (e.g., rejected 0-RTT packets or failed MTU probes).
type PacketNeuterObserver interface {
	OnPacketNeutered(number PacketNumber)
}

type RTTStatsProvider interface {
	MinRTT() time.Duration
	LatestRTT() time.Duration
	SmoothedRTT() time.Duration
	MeanDeviation() time.Duration
	MaxAckDelay() time.Duration
	PTO(includeMaxAckDelay bool) time.Duration
	UpdateRTT(sendDelta, ackDelay time.Duration)
	SetMaxAckDelay(mad time.Duration)
	SetInitialRTT(t time.Duration)
}

// ApplicationLimitedController optionally receives application supply state from
// the connection's send loop. false enables explicit reporting; true reports
// that application data is exhausted. Transport backpressure alone is not
// application limitation: the connection must first check all application queues.
// Calls are serialized with congestion events on the connection goroutine.
type ApplicationLimitedController interface {
	SetApplicationLimited(bool)
}
