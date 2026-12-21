package quic

import (
	"testing"

	"github.com/olicesx/quic-go/internal/utils"
	"github.com/olicesx/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func TestDatagramQueueLazyReceiveRing(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	require.Equal(t, 0, q.rcvQueue.Cap(), "idle datagramQueue must not preallocate receive ring")

	f := &wire.DatagramFrame{Data: []byte("hello")}
	q.HandleDatagramFrame(f)
	require.Equal(t, maxDatagramRcvQueueLen, q.rcvQueue.Cap(), "first datagram allocates full receive ring")
	require.Equal(t, 1, q.rcvQueue.Len())
}
