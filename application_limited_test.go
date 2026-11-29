package quic

import (
	"context"
	"testing"
	"time"

	"github.com/olicesx/quic-go/internal/ackhandler"
	"github.com/olicesx/quic-go/internal/flowcontrol"
	"github.com/olicesx/quic-go/internal/protocol"
	"github.com/olicesx/quic-go/internal/wire"
)

type applicationLimitedHandler struct {
	ackhandler.SentPacketHandler
	calls int
}

func (h *applicationLimitedHandler) OnApplicationLimited() { h.calls++ }

type framerStreamSender struct {
	framer *framer
}

func (s *framerStreamSender) onHasStreamData(id protocol.StreamID, str sendStreamI) {
	s.framer.AddActiveStream(id, str)
}

func (s *framerStreamSender) onHasStreamControlFrame(id protocol.StreamID, str streamControlFrameGetter) {
	s.framer.AddStreamWithControlFrames(id, str)
}

func (s *framerStreamSender) onHasConnectionData() {}

func (s *framerStreamSender) onStreamCompleted(id protocol.StreamID) {
	s.framer.RemoveActiveStream(id)
}

func TestApplicationLimitedRequiresEmptyQueues(t *testing.T) {
	h := &applicationLimitedHandler{}
	f := newFramer(nil)
	s := &connection{sentPacketHandler: h, framer: f, retransmissionQueue: &retransmissionQueue{}}
	s.reportApplicationLimited()
	if h.calls != 1 {
		t.Fatal("empty supply was not reported")
	}
	f.QueueControlFrame(&wire.PingFrame{})
	s.reportApplicationLimited()
	if h.calls != 1 {
		t.Fatal("queued control data reported idle")
	}
}

func TestApplicationLimitedPendingDatagramAndRetransmission(t *testing.T) {
	h := &applicationLimitedHandler{}
	q := newDatagramQueue(func() {}, nil)
	q.sendQueue.PushBack(queuedDatagram{frame: &wire.DatagramFrame{Data: []byte{1}}})
	s := &connection{sentPacketHandler: h, framer: newFramer(nil), retransmissionQueue: &retransmissionQueue{}, datagramQueue: q}
	s.reportApplicationLimited()
	if h.calls != 0 {
		t.Fatal("queued DATAGRAM reported idle")
	}
	q.sendQueue.PopFront()
	s.retransmissionQueue.appData = []wire.Frame{&wire.PingFrame{}}
	s.reportApplicationLimited()
	if h.calls != 0 {
		t.Fatal("retransmission reported idle")
	}
	s.retransmissionQueue.appData = nil
	s.reportApplicationLimited()
	if h.calls != 1 {
		t.Fatal("drained queues did not report idle")
	}
}

func TestApplicationLimitedIgnoresFlowControlBlockedStreams(t *testing.T) {
	type flowControlCase struct {
		name           string
		streamWindow   protocol.ByteCount
		connWindow     protocol.ByteCount
		unblockStream1 bool // true: MAX_STREAM_DATA before MAX_DATA; false: MAX_DATA before MAX_STREAM_DATA
	}
	cases := []flowControlCase{
		{name: "stream_window_exhausted", streamWindow: 3, connWindow: 100, unblockStream1: true},
		{name: "conn_window_exhausted", streamWindow: 100, connWindow: 3, unblockStream1: false},
		{name: "both_exhausted_unblock_stream_first", streamWindow: 3, connWindow: 3, unblockStream1: true},
		{name: "both_exhausted_unblock_conn_first", streamWindow: 3, connWindow: 3, unblockStream1: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			connFC := flowcontrol.NewConnectionFlowController(0, 0, nil, nil, nil)
			connFC.UpdateSendWindow(tc.connWindow)
			f := newFramer(connFC)
			sender := &framerStreamSender{framer: f}
			streamFC := flowcontrol.NewStreamFlowController(4, connFC, 0, 0, tc.streamWindow, nil, nil)
			str := newSendStream(context.Background(), 4, sender, streamFC)

			h := &applicationLimitedHandler{}
			s := &connection{sentPacketHandler: h, framer: f, retransmissionQueue: &retransmissionQueue{}}

			if _, err := str.Write([]byte("foobar")); err != nil {
				t.Fatalf("Write failed: %v", err)
			}
			// Pop first 3 bytes, exhausting whichever flow-control window(s) are 3.
			_, sfs, _ := f.Append(nil, nil, 1000, time.Now(), protocol.Version1)
			if len(sfs) != 1 || string(sfs[0].Frame.Data) != "foo" {
				t.Fatalf("first Append got %d stream frames, want single 'foo'", len(sfs))
			}
			if f.HasData() {
				t.Fatal("flow-control-blocked stream must not make framer.HasData return true")
			}
			if !f.HasPendingData() {
				t.Fatal("expected HasPendingData to be true while 'bar' is pending")
			}
			s.reportApplicationLimited()
			if h.calls != 0 {
				t.Fatalf("flow-control-blocked stream reported application-limited (%d calls)", h.calls)
			}

			// Partially unblock one window when both are exhausted; stream must remain non-app-limited.
			if tc.streamWindow == 3 && tc.connWindow == 3 {
				if tc.unblockStream1 {
					str.updateSendWindow(100)
					_, sfs, _ = f.Append(nil, nil, 1000, time.Now(), protocol.Version1)
					if len(sfs) != 0 {
						t.Fatalf("expected 0 frames while conn window still 0, got %d", len(sfs))
					}
				} else {
					f.UpdateSendWindow(100)
				}
				if f.HasData() {
					t.Fatal("still-blocked stream must not make framer.HasData return true")
				}
				if !f.HasPendingData() {
					t.Fatal("expected HasPendingData to stay true while second window is still 0")
				}
				s.reportApplicationLimited()
				if h.calls != 0 {
					t.Fatalf("partially unblocked stream reported application-limited (%d calls)", h.calls)
				}
			}

			// Lift remaining window(s) and drain "bar".
			str.updateSendWindow(100)
			f.UpdateSendWindow(100)
			_, sfs, _ = f.Append(nil, nil, 1000, time.Now(), protocol.Version1)
			if len(sfs) != 1 || string(sfs[0].Frame.Data) != "bar" {
				t.Fatalf("second Append got %d stream frames, want single 'bar'", len(sfs))
			}
			if f.HasData() || f.HasPendingData() {
				t.Fatal("expected drained stream to leave framer empty and unblocked")
			}
			s.reportApplicationLimited()
			if h.calls != 1 {
				t.Fatalf("expected 1 application-limited report after draining, got %d", h.calls)
			}
		})
	}
}

func TestApplicationLimitedClearsCanceledFlowControlBlockedStream(t *testing.T) {
	connFC := flowcontrol.NewConnectionFlowController(0, 0, nil, nil, nil)
	connFC.UpdateSendWindow(100)
	f := newFramer(connFC)
	sender := &framerStreamSender{framer: f}
	streamFC := flowcontrol.NewStreamFlowController(4, connFC, 0, 0, 3, nil, nil)
	str := newSendStream(context.Background(), 4, sender, streamFC)

	h := &applicationLimitedHandler{}
	s := &connection{sentPacketHandler: h, framer: f, retransmissionQueue: &retransmissionQueue{}}

	if _, err := str.Write([]byte("foobar")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	_, _, _ = f.Append(nil, nil, 1000, time.Now(), protocol.Version1)
	if !f.HasPendingData() {
		t.Fatal("expected stream to be tracked as pending while flow-control blocked")
	}

	// Cancel the stream and pop its RESET_STREAM frame; no pending stream data remains.
	str.CancelWrite(0)
	_, _, _ = f.Append(nil, nil, 1000, time.Now(), protocol.Version1)
	if f.HasPendingData() {
		t.Fatal("canceled stream must not keep HasPendingData true")
	}
	s.reportApplicationLimited()
	if h.calls != 1 {
		t.Fatalf("expected 1 application-limited report after canceling blocked stream, got %d", h.calls)
	}
}

func TestApplicationLimitedAtomicAcrossBlockedToActiveTransition(t *testing.T) {
	connFC := flowcontrol.NewConnectionFlowController(0, 0, nil, nil, nil)
	connFC.UpdateSendWindow(100)
	f := newFramer(connFC)
	sender := &framerStreamSender{framer: f}
	streamFC := flowcontrol.NewStreamFlowController(4, connFC, 0, 0, 3, nil, nil)
	str := newSendStream(context.Background(), 4, sender, streamFC)

	h := &applicationLimitedHandler{}
	s := &connection{sentPacketHandler: h, framer: f, retransmissionQueue: &retransmissionQueue{}}

	if _, err := str.Write([]byte("foobar")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	_, _, _ = f.Append(nil, nil, 1000, time.Now(), protocol.Version1)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 5000 {
			f.AddActiveStream(4, str)
			// Re-block by popping while stream window stays 0.
			_, _, _ = f.Append(nil, nil, 1000, time.Now(), protocol.Version1)
		}
	}()
	for {
		select {
		case <-done:
			if h.calls != 0 {
				t.Fatalf("concurrent blocked<->active transitions falsely reported application-limited %d times", h.calls)
			}
			return
		default:
			s.reportApplicationLimited()
		}
	}
}
