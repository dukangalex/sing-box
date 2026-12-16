package route

import (
	"net"
	"syscall"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// connectedPacketConn keeps udp_connect datagram semantics. A stream read waiter
// may cap reads at its stream buffer size and discard successful empty UDP reads.
// Do not make this adapter replaceable by the underlying stream connection.
type connectedPacketConn struct {
	net.Conn
	destination M.Socksaddr
}

func newConnectedPacketConn(conn net.Conn) N.NetPacketConn {
	return &connectedPacketConn{Conn: conn, destination: M.SocksaddrFromNet(conn.RemoteAddr())}
}

func (c *connectedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, c.destination.UDPAddr(), err
}

func (c *connectedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Conn.Write(p)
}

func (c *connectedPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, err := c.Conn.Read(buffer.FreeBytes())
	buffer.Truncate(n)
	return c.destination, err
}

func (c *connectedPacketConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	_, err := c.Conn.Write(buffer.Bytes())
	return err
}

// UDP payloads may span the full reassembled datagram, not a stream-copy buffer.
func (c *connectedPacketConn) ReaderMTU() int { return 0xffff }
func (c *connectedPacketConn) Upstream() any  { return c.Conn }

// Only a raw UDP socket may expose the syscall packet optimization. Wrappers
// always retain their Read/Write/Close hooks, even if they expose SyscallConn.
// The view has no stream reader and never unwraps a connection.
type connectedPacketReadView struct {
	N.NetPacketConn
	syscall.Conn
}

func (c *connectedPacketConn) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	syscallConn, ok := c.Conn.(*net.UDPConn)
	if !ok {
		return nil, false
	}
	waiter, ok := bufio.CreatePacketReadWaiter(&connectedPacketReadView{c, syscallConn})
	if !ok {
		return nil, false
	}
	return &connectedPacketReadWaiter{PacketReadWaiter: waiter, destination: c.destination}, true
}

type connectedPacketReadWaiter struct {
	N.PacketReadWaiter
	destination M.Socksaddr
}

func (w *connectedPacketReadWaiter) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	buffer, _, err := w.PacketReadWaiter.WaitReadPacket()
	return buffer, w.destination, err
}
