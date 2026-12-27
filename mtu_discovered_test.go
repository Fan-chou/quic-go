package quic

import (
	"testing"
	"time"

	"github.com/olicesx/quic-go/internal/protocol"
	"github.com/olicesx/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestMTUDiscovererOnDoneAckConvergence(t *testing.T) {
	var increased []protocol.ByteCount
	var doneAtIncrease int
	doneCalls := 0
	d := newMTUDiscoverer(
		&utils.RTTStats{},
		1200,
		1500,
		func(s protocol.ByteCount) { increased = append(increased, s) },
		nil,
	)
	d.onDone = func() {
		doneCalls++
		doneAtIncrease = len(increased)
	}
	now := time.Now()
	d.Start(now)
	for d.ShouldSendProbe(now) {
		ping, _ := d.GetPing(now)
		ping.Handler.OnAcked(ping.Frame)
	}
	require.True(t, d.done())
	require.Equal(t, 1, doneCalls)
	require.Equal(t, len(increased), doneAtIncrease, "onDone must run after mtuIncreased")
}

func TestMTUDiscovererOnDoneLossConvergence(t *testing.T) {
	doneCalls := 0
	d := newMTUDiscoverer(&utils.RTTStats{}, 1200, 1260, func(protocol.ByteCount) {}, nil)
	d.onDone = func() { doneCalls++ }
	now := time.Now()
	d.Start(now)
	for i := 0; i < 20 && d.ShouldSendProbe(now); i++ {
		ping, _ := d.GetPing(now)
		ping.Handler.OnLost(ping.Frame)
	}
	require.True(t, d.done())
	require.GreaterOrEqual(t, doneCalls, 1)
}

func TestPathMTUDiscoveredOnHandshakeConfirmed(t *testing.T) {
	t.Run("disabled", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		tc := newClientTestConnection(t, mockCtrl, &Config{DisablePathMTUDiscovery: true}, false)
		require.False(t, tc.conn.PathMTUDiscovered())
		require.NoError(t, tc.conn.handleHandshakeDoneFrame(tc.conn.creationTime))
		require.True(t, tc.conn.PathMTUDiscovered())
	})

	t.Run("no_df_capability", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		tc := newClientTestConnection(t, mockCtrl, &Config{DisablePathMTUDiscovery: false}, false)
		tc.conn.conn = &noDFSendConn{sendConn: tc.conn.conn}
		require.False(t, tc.conn.PathMTUDiscovered())
		require.NoError(t, tc.conn.handleHandshakeDoneFrame(tc.conn.creationTime))
		require.True(t, tc.conn.PathMTUDiscovered())
	})
}

type noDFSendConn struct {
	sendConn
}

func (c *noDFSendConn) capabilities() connCapabilities {
	caps := c.sendConn.capabilities()
	caps.DF = false
	return caps
}
