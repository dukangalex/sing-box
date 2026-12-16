package tuic

import (
	"context"
	"errors"
	"github.com/sagernet/sing/common/buf"
	SB "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"testing"
)

type gate41Reader struct{ c N.PacketConn }

func (r gate41Reader) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) { return r.c.ReadPacket(b) }

var gate41Stop = errors.New("two packets received")

type gate41Writer struct{ sizes *[]int }

func (w gate41Writer) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	*w.sizes = append(*w.sizes, b.Len())
	b.Release()
	if len(*w.sizes) == 2 {
		return gate41Stop
	}
	return nil
}
func gate41Input(c *udpPacketConn, p []byte) {
	m := allocMessage()
	m.fragmentTotal = 1
	m.destination = M.ParseSocksaddr("127.0.0.1:12345")
	m.data = buf.As(p)
	c.inputPacket(m)
}
func TestGate41PoolAndWaiter(t *testing.T) {
	t.Run("forced_pool", func(t *testing.T) {
		c := newUDPPacketConn(context.Background(), nil, false, false, func() {})
		gate41Input(c, []byte{})
		gate41Input(c, []byte("abc"))
		sizes := []int{}
		_, err := SB.CopyPacket(gate41Writer{&sizes}, gate41Reader{c})
		if !errors.Is(err, gate41Stop) || len(sizes) != 2 || sizes[0] != 0 || sizes[1] != 3 {
			t.Fatalf("err=%v sizes=%v", err, sizes)
		}
		t.Logf("forced pool forwarded sizes %v", sizes)
	})
	t.Run("waiter", func(t *testing.T) {
		c := newUDPPacketConn(context.Background(), nil, false, false, func() {})
		gate41Input(c, []byte{})
		b, addr, err := c.WaitReadPacket()
		if err != nil || b == nil || b.Len() != 0 || addr.Port != 12345 {
			t.Fatalf("buffer=%v address=%v err=%v", b, addr, err)
		}
		b.Release()
		t.Log("direct waiter returned empty packet without EOF")
	})
}
