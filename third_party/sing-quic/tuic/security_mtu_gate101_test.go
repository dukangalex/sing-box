package tuic

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/sagernet/sing/common/buf"
	SB "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var g101Stop = errors.New("fixture complete")

type g101Sink struct {
	want []byte
	got  []byte
}

func (s *g101Sink) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	s.got = append([]byte{}, b.Bytes()...)
	b.Release()
	return g101Stop
}

type g101Pool struct{ c *udpPacketConn }

func (s g101Pool) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) { return s.c.ReadPacket(b) }
func (s g101Pool) ReaderMTU() int {
	if r, ok := any(s.c).(N.ReaderWithMTU); ok {
		return r.ReaderMTU()
	}
	return 0
}
func g101Input(c *udpPacketConn, p []byte) {
	m := allocMessage()
	m.fragmentTotal = 1
	m.destination = M.ParseSocksaddr("127.0.0.1:12345")
	m.data = buf.As(p)
	c.inputPacket(m)
}
func TestGate101MTUContract(t *testing.T) {
	c := newUDPPacketConn(context.Background(), nil, false, false, func() {})
	r, rok := any(c).(N.ReaderWithMTU)
	w, wok := any(c).(N.WriterWithMTU)
	if !rok || !wok {
		t.Fatalf("TUIC missing reader/writer MTU declaration: %v %v", rok, wok)
	}
	if r.ReaderMTU() != 65535 || w.WriterMTU() != 65535 {
		t.Fatal("not TUIC uint16 payload limit")
	}
	for _, o := range []N.ReadWaitOptions{N.NewReadWaitOptions(c, nil), N.NewReadWaitOptions(nil, c)} {
		b := o.NewPacketBuffer()
		if o.MTU != 65535 || b.FreeLen() < 65535 {
			t.Fatalf("options=%+v free=%d", o, b.FreeLen())
		}
		b.Release()
	}
}
func TestGate101LargePoolAndWaiter(t *testing.T) {
	for _, size := range []int{0, 1, 4096, 16384, 16385, 60000, 65535} {
		p := make([]byte, size)
		for i := range p {
			p[i] = byte(i % 251)
		}
		c := newUDPPacketConn(context.Background(), nil, false, false, func() {})
		g101Input(c, p)
		sink := &g101Sink{want: p}
		_, err := SB.CopyPacket(sink, g101Pool{c})
		if !errors.Is(err, g101Stop) || !bytes.Equal(p, sink.got) {
			t.Fatalf("pool size=%d got=%d err=%v", size, len(sink.got), err)
		}
		c = newUDPPacketConn(context.Background(), nil, false, false, func() {})
		g101Input(c, p)
		o := N.NewReadWaitOptions(c, nil)
		o.FrontHeadroom = 32
		o.RearHeadroom = 17
		c.InitializeReadWaiter(o)
		b, _, err := c.WaitReadPacket()
		if err != nil {
			t.Fatalf("headroom waiter size=%d err=%v", size, err)
		}
		if !bytes.Equal(b.Bytes(), p) || b.Start() < 32 || b.FreeLen() < 17 {
			t.Fatalf("headroom size=%d got=%d start=%d free=%d", size, b.Len(), b.Start(), b.FreeLen())
		}
		b.Release()
	}
}
func TestGate101OversizeStillRejected(t *testing.T) {
	c := newUDPPacketConn(context.Background(), nil, false, false, func() {})
	d := M.ParseSocksaddr("127.0.0.1:12345")
	if _, e := c.WriteTo(make([]byte, 65536), d.UDPAddr()); e == nil {
		t.Fatal("oversize WriteTo accepted")
	}
	b := buf.NewSize(65536)
	b.Extend(65536)
	if e := c.WritePacket(b, d); e == nil {
		t.Fatal("oversize WritePacket accepted")
	}
}
