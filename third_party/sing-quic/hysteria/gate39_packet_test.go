package hysteria

import (
	"context"
	"errors"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/pipe"
	"io"
	"net"
	"testing"
)

func gate39Conn() *udpPacketConn {
	return &udpPacketConn{ctx: context.Background(), data: make(chan *udpMessage, 2), readDeadline: pipe.MakeDeadline()}
}
func gate39Put(c *udpPacketConn, p []byte) {
	m := allocMessage()
	m.host = "127.0.0.1"
	m.port = 12345
	m.fragmentTotal = 1
	m.data = buf.As(p)
	c.data <- m
}
func TestGate39PacketReaderVariants(t *testing.T) {
	t.Run("read-packet-empty-then-nonempty", func(t *testing.T) {
		c := gate39Conn()
		gate39Put(c, []byte{})
		gate39Put(c, []byte("abc"))
		b := buf.NewSize(8)
		defer b.Release()
		a, e := c.ReadPacket(b)
		if e != nil || b.Len() != 0 || a.Port != 12345 {
			t.Fatalf("empty a=%v len=%d err=%v", a, b.Len(), e)
		}
		a, e = c.ReadPacket(b)
		if e != nil || string(b.Bytes()) != "abc" || a.Port != 12345 {
			t.Fatalf("next a=%v data=%q err=%v", a, b.Bytes(), e)
		}
	})
	t.Run("readfrom-empty-then-nonempty", func(t *testing.T) {
		c := gate39Conn()
		gate39Put(c, []byte{})
		gate39Put(c, []byte("abc"))
		b := make([]byte, 8)
		n, a, e := c.ReadFrom(b)
		if e != nil || n != 0 || a.(*net.UDPAddr).Port != 12345 {
			t.Fatalf("empty n=%d addr=%v err=%v", n, a, e)
		}
		n, a, e = c.ReadFrom(b)
		if e != nil || string(b[:n]) != "abc" {
			t.Fatalf("next n=%d addr=%v err=%v", n, a, e)
		}
	})
	t.Run("waiter-empty", func(t *testing.T) {
		c := gate39Conn()
		gate39Put(c, []byte{})
		b, a, e := c.WaitReadPacket()
		if e != nil || b == nil || b.Len() != 0 || a.Port != 12345 {
			t.Fatalf("empty buffer=%v addr=%v err=%v", b, a, e)
		}
		b.Release()
	})
	t.Run("nonempty-full-buffer-remains-error", func(t *testing.T) {
		c := gate39Conn()
		gate39Put(c, []byte("x"))
		b := buf.NewSize(1)
		defer b.Release()
		b.WriteByte(1)
		_, e := c.ReadPacket(b)
		if !errors.Is(e, io.ErrShortBuffer) {
			t.Fatalf("want short buffer got %v", e)
		}
	})
}
