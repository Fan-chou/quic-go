package quic

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/olicesx/quic-go/internal/ackhandler"
	"github.com/olicesx/quic-go/internal/flowcontrol"
	"github.com/olicesx/quic-go/internal/protocol"
	"github.com/olicesx/quic-go/internal/utils/ringbuffer"
	"github.com/olicesx/quic-go/internal/wire"
	"github.com/olicesx/quic-go/quicvarint"
)

const (
	maxPathResponses = 256
	maxControlFrames = 16 << 10
)

// This is the largest possible size of a stream-related control frame
// (which is the RESET_STREAM frame).
const maxStreamControlFrameSize = 25

// sendState says what a stream can send after popping a STREAM frame.
type sendState uint8

const (
	// The stream has nothing to send.
	sendStateIdle sendState = iota
	// The stream has more data to send.
	sendStateReady
	// The stream has more data to send, but is blocked on connection flow control.
	sendStateConnBlocked
	// The stream has more data to send, but is blocked on stream flow control
	// (possibly also on connection flow control). It is queued again when it
	// receives a MAX_STREAM_DATA frame, or has data not requiring flow control.
	sendStateStreamBlocked
)

type streamControlFrameGetter interface {
	getControlFrame(time.Time) (_ ackhandler.Frame, ok, hasMore bool)
}

type framer struct {
	mutex sync.Mutex

	activeStreams map[protocol.StreamID]sendStreamI
	// Streams blocked on connection flow control aren't in the active queue.
	// They are queued again when the connection's send window increases.
	connBlockedStreams map[protocol.StreamID]sendStreamI
	// Streams blocked on stream flow control aren't in the active queue.
	// They are tracked here so application-limited detection does not confuse
	// peer flow-control backpressure with exhausted application supply.
	streamBlockedStreams     map[protocol.StreamID]sendStreamI
	streamQueue              ringbuffer.RingBuffer[protocol.StreamID]
	streamsWithControlFrames map[protocol.StreamID]streamControlFrameGetter

	controlFrameMutex          sync.Mutex
	controlFrames              []wire.Frame
	pathResponses              []*wire.PathResponseFrame
	connFlowController         flowcontrol.ConnectionFlowController
	queuedTooManyControlFrames atomic.Bool
}

func newFramer(connFlowController flowcontrol.ConnectionFlowController) *framer {
	return &framer{
		activeStreams:            make(map[protocol.StreamID]sendStreamI),
		connBlockedStreams:       make(map[protocol.StreamID]sendStreamI),
		streamBlockedStreams:     make(map[protocol.StreamID]sendStreamI),
		streamsWithControlFrames: make(map[protocol.StreamID]streamControlFrameGetter),
		connFlowController:       connFlowController,
	}
}

func (f *framer) HasData() bool {
	f.mutex.Lock()
	hasData := !f.streamQueue.Empty()
	f.mutex.Unlock()
	if hasData {
		return true
	}
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()
	return len(f.streamsWithControlFrames) > 0 || len(f.controlFrames) > 0 || len(f.pathResponses) > 0
}

// HasPendingData reports whether the framer has any sendable frames or any
// stream with pending data blocked by connection-level or stream-level flow
// control. Checking streamQueue and both blocked maps under a single mutex
// acquisition avoids missing a stream moved back to streamQueue by a concurrent
// Write/AddActiveStream between separate lock acquisitions.
func (f *framer) HasPendingData() bool {
	f.mutex.Lock()
	hasPending := !f.streamQueue.Empty() ||
		f.hasLiveBlockedStreamLocked(f.connBlockedStreams) ||
		f.hasLiveBlockedStreamLocked(f.streamBlockedStreams)
	f.mutex.Unlock()
	if hasPending {
		return true
	}
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()
	return len(f.streamsWithControlFrames) > 0 || len(f.controlFrames) > 0 || len(f.pathResponses) > 0
}

func (f *framer) hasLiveBlockedStreamLocked(streams map[protocol.StreamID]sendStreamI) bool {
	for id, str := range streams {
		if checker, ok := str.(interface{ hasPendingStreamData() bool }); ok {
			if !checker.hasPendingStreamData() {
				delete(streams, id)
				continue
			}
		}
		return true
	}
	return false
}

func (f *framer) QueueControlFrame(frame wire.Frame) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	if pr, ok := frame.(*wire.PathResponseFrame); ok {
		// Only queue up to maxPathResponses PATH_RESPONSE frames.
		// This limit should be high enough to never be hit in practice,
		// unless the peer is doing something malicious.
		if len(f.pathResponses) >= maxPathResponses {
			return
		}
		f.pathResponses = append(f.pathResponses, pr)
		return
	}
	// This is a hack.
	if len(f.controlFrames) >= maxControlFrames {
		f.queuedTooManyControlFrames.Store(true)
		return
	}
	f.controlFrames = append(f.controlFrames, frame)
}

func (f *framer) Append(
	frames []ackhandler.Frame,
	streamFrames []ackhandler.StreamFrame,
	maxLen protocol.ByteCount,
	now time.Time,
	v protocol.Version,
) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
	f.controlFrameMutex.Lock()
	frames, controlFrameLen := f.appendControlFrames(frames, maxLen, now, v)
	maxLen -= controlFrameLen

	var lastFrame ackhandler.StreamFrame
	var streamFrameLen protocol.ByteCount
	// set if a stream sent new data, or has data but is blocked on stream flow control
	var hasData bool
	f.mutex.Lock()
	// pop STREAM frames, until less than 128 bytes are left in the packet
	numActiveStreams := f.streamQueue.Len()
	for i := 0; i < numActiveStreams; i++ {
		if protocol.MinStreamFrameSize > maxLen {
			break
		}
		sf, blocked := f.getNextStreamFrame(maxLen, v)
		if sf.Frame != nil {
			streamFrames = append(streamFrames, sf)
			maxLen -= sf.Frame.Length(v)
			lastFrame = sf
			streamFrameLen += sf.Frame.Length(v)
			if sf.Frame.DataLen() > 0 {
				hasData = true
			}
		}
		// If the stream just became blocked on stream flow control, attempt to pack the
		// STREAM_DATA_BLOCKED into the same packet.
		if blocked != nil {
			hasData = true
			l := blocked.Length(v)
			// In case it doesn't fit, queue it for the next packet.
			if maxLen < l {
				f.controlFrames = append(f.controlFrames, blocked)
				break
			}
			frames = append(frames, ackhandler.Frame{Frame: blocked})
			maxLen -= l
			controlFrameLen += l
		}
	}

	if blocked := f.maybeGetDataBlockedFrame(hasData); blocked != nil {
		l := blocked.Length(v)
		// In case it doesn't fit, queue it for the next packet.
		if maxLen >= l {
			frames = append(frames, ackhandler.Frame{Frame: blocked})
			controlFrameLen += l
		} else {
			f.controlFrames = append(f.controlFrames, blocked)
		}
	}

	f.mutex.Unlock()
	f.controlFrameMutex.Unlock()

	if lastFrame.Frame != nil {
		// account for the smaller size of the last STREAM frame
		streamFrameLen -= lastFrame.Frame.Length(v)
		lastFrame.Frame.DataLenPresent = false
		streamFrameLen += lastFrame.Frame.Length(v)
	}

	return frames, streamFrames, controlFrameLen + streamFrameLen
}

// maybeGetDataBlockedFrame must be called with the mutex held.
func (f *framer) maybeGetDataBlockedFrame(hasData bool) *wire.DataBlockedFrame {
	// Only report the connection as blocked if a stream has data to send.
	if !hasData && len(f.connBlockedStreams) == 0 {
		return nil
	}
	isBlocked, offset := f.connFlowController.IsNewlyBlocked()
	if !isBlocked {
		return nil
	}
	return &wire.DataBlockedFrame{MaximumData: offset}
}

func (f *framer) appendControlFrames(
	frames []ackhandler.Frame,
	maxLen protocol.ByteCount,
	now time.Time,
	v protocol.Version,
) ([]ackhandler.Frame, protocol.ByteCount) {
	var length protocol.ByteCount
	// add a PATH_RESPONSE first, but only pack a single PATH_RESPONSE per packet
	if len(f.pathResponses) > 0 {
		frame := f.pathResponses[0]
		frameLen := frame.Length(v)
		if frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame})
			length += frameLen
			f.pathResponses = f.pathResponses[1:]
		}
	}

	// add stream-related control frames
	for id, str := range f.streamsWithControlFrames {
	start:
		remainingLen := maxLen - length
		if remainingLen <= maxStreamControlFrameSize {
			break
		}
		fr, ok, hasMore := str.getControlFrame(now)
		if !hasMore {
			delete(f.streamsWithControlFrames, id)
		}
		if !ok {
			continue
		}
		frames = append(frames, fr)
		length += fr.Frame.Length(v)
		if hasMore {
			// It is rare that a stream has more than one control frame to queue.
			// We don't want to spawn another loop for just to cover that case.
			goto start
		}
	}

	for len(f.controlFrames) > 0 {
		frame := f.controlFrames[len(f.controlFrames)-1]
		frameLen := frame.Length(v)
		if length+frameLen > maxLen {
			break
		}
		frames = append(frames, ackhandler.Frame{Frame: frame})
		length += frameLen
		f.controlFrames = f.controlFrames[:len(f.controlFrames)-1]
	}

	return frames, length
}

// QueuedTooManyControlFrames says if the control frame queue exceeded its maximum queue length.
// This is a hack.
// It is easier to implement than propagating an error return value in QueueControlFrame.
// The correct solution would be to queue frames with their respective structs.
// See https://github.com/olicesx/quic-go/issues/4271 for the queueing of stream-related control frames.
func (f *framer) QueuedTooManyControlFrames() bool {
	return f.queuedTooManyControlFrames.Load()
}

func (f *framer) AddActiveStream(id protocol.StreamID, str sendStreamI) {
	f.mutex.Lock()
	if _, ok := f.activeStreams[id]; !ok {
		// A stream blocked on flow control is queued again, since it might now
		// have flow control credit or data that doesn't need credit (e.g. FIN or retransmission).
		delete(f.connBlockedStreams, id)
		delete(f.streamBlockedStreams, id)
		f.streamQueue.PushBack(id)
		f.activeStreams[id] = str
	}
	f.mutex.Unlock()
}

func (f *framer) AddStreamWithControlFrames(id protocol.StreamID, str streamControlFrameGetter) {
	f.controlFrameMutex.Lock()
	if _, ok := f.streamsWithControlFrames[id]; !ok {
		f.streamsWithControlFrames[id] = str
	}
	f.controlFrameMutex.Unlock()
}

// RemoveActiveStream is called when a stream completes.
func (f *framer) RemoveActiveStream(id protocol.StreamID) {
	f.mutex.Lock()
	delete(f.activeStreams, id)
	delete(f.connBlockedStreams, id)
	delete(f.streamBlockedStreams, id)
	// We don't delete the stream from the streamQueue,
	// since we'd have to iterate over the ringbuffer.
	// Instead, we check if the stream is still in activeStreams when appending STREAM frames.
	f.mutex.Unlock()
}

// UpdateSendWindow is called when the peer increases the connection-level flow control limit.
func (f *framer) UpdateSendWindow(offset protocol.ByteCount) {
	if !f.connFlowController.UpdateSendWindow(offset) {
		return
	}

	f.mutex.Lock()
	defer f.mutex.Unlock()

	for id, str := range f.connBlockedStreams {
		if _, ok := f.activeStreams[id]; !ok {
			f.streamQueue.PushBack(id)
			f.activeStreams[id] = str
		}
	}
	clear(f.connBlockedStreams)
}

func (f *framer) getNextStreamFrame(maxLen protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame) {
	id := f.streamQueue.PopFront()
	// This should never return an error. Better check it anyway.
	// The stream will only be in the streamQueue, if it enqueued itself there.
	str, ok := f.activeStreams[id]
	// The stream might have been removed after being enqueued.
	if !ok {
		return ackhandler.StreamFrame{}, nil
	}
	// For the last STREAM frame, we'll remove the DataLen field later.
	// Therefore, we can pretend to have more bytes available when popping
	// the STREAM frame (which will always have the DataLen set).
	maxLen += protocol.ByteCount(quicvarint.Len(uint64(maxLen)))
	frame, blocked, state := str.popStreamFrame(maxLen, v)
	switch state {
	case sendStateIdle:
		delete(f.activeStreams, id)
	case sendStateReady: // put the stream back in the queue (at the end)
		f.streamQueue.PushBack(id)
	case sendStateConnBlocked:
		delete(f.activeStreams, id)
		f.connBlockedStreams[id] = str
	case sendStateStreamBlocked:
		delete(f.activeStreams, id)
		f.streamBlockedStreams[id] = str
	}
	// Note that the frame.Frame can be nil:
	// * if the stream was canceled after it said it had data
	// * the remaining size doesn't allow us to add another STREAM frame
	// * if the stream is blocked on flow control
	return frame, blocked
}

func (f *framer) Handle0RTTRejection() {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	f.streamQueue.Clear()
	clear(f.activeStreams)
	clear(f.connBlockedStreams)
	clear(f.streamBlockedStreams)
	var j int
	for i, frame := range f.controlFrames {
		switch frame.(type) {
		case *wire.MaxDataFrame, *wire.MaxStreamDataFrame, *wire.MaxStreamsFrame,
			*wire.DataBlockedFrame, *wire.StreamDataBlockedFrame, *wire.StreamsBlockedFrame:
			continue
		default:
			f.controlFrames[j] = f.controlFrames[i]
			j++
		}
	}
	f.controlFrames = slices.Delete(f.controlFrames, j, len(f.controlFrames))
}
