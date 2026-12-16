package route

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A net.Conn wrapper intentionally hides net.PacketConn/syscall capabilities.
// The packet fallback must work without unwrapping or stream read waiters.
type gate102ConnOnly struct{ net.Conn }

func TestGate102ConnectedPackets(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		for _, hidden := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/hidden=%v", network, hidden), func(t *testing.T) {
				host := "127.0.0.1:0"
				if network == "udp6" {
					host = "[::1]:0"
				}
				origin, err := net.ListenPacket(network, host)
				if err != nil {
					t.Fatal(err)
				}
				defer origin.Close()
				raw, err := net.Dial(network, origin.LocalAddr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				var input net.Conn = raw
				if hidden {
					input = &gate102ConnOnly{raw}
				}
				c := newConnectedPacketConn(input)
				defer c.Close()
				waiter, hasWaiter := bufio.CreatePacketReadWaiter(c)
				options := N.NewReadWaitOptions(c, nil)
				options.FrontHeadroom = 32
				options.RearHeadroom = 17
				if hasWaiter {
					waiter.InitializeReadWaiter(options)
				}
				t.Logf("conn=%T waiter=%T available=%v MTU=%d", c, waiter, hasWaiter, options.MTU)
				// Writes go only to the connected peer, ignoring the supplied destination.
				c.SetDeadline(time.Now().Add(3 * time.Second))
				origin.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err = c.WriteTo([]byte{1}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); err != nil {
					t.Fatal(err)
				}
				a := make([]byte, 65535)
				_, peer, err := origin.ReadFrom(a)
				if err != nil {
					t.Fatal(err)
				}
				for _, size := range []int{0, 1, 16384, 32768, 32769, 60000, 65507, 0, 3} {
					p := bytes.Repeat([]byte{byte(size % 251)}, size)
					if _, err = origin.WriteTo(p, peer); err != nil {
						t.Fatal(err)
					}
					var b *buf.Buffer
					var d M.Socksaddr
					if hasWaiter {
						b, d, err = waiter.WaitReadPacket()
					} else {
						b = options.NewPacketBuffer()
						d, err = c.ReadPacket(b)
					}
					if err != nil {
						t.Fatalf("size=%d: %v", size, err)
					}
					got := append([]byte(nil), b.Bytes()...)
					b.Release()
					if !bytes.Equal(got, p) || d.String() != origin.LocalAddr().String() {
						t.Errorf("want=%d got=%d peer=%s", size, len(got), d)
					}
					// Exercise the explicit pool path independently of optimized waiter selection.
					if _, err = origin.WriteTo(p, peer); err != nil {
						t.Fatal(err)
					}
					b = options.NewPacketBuffer()
					d, err = c.ReadPacket(b)
					got = append([]byte(nil), b.Bytes()...)
					b.Release()
					if err != nil || !bytes.Equal(got, p) || d.String() != origin.LocalAddr().String() {
						t.Errorf("pool want=%d got=%d err=%v peer=%s", size, len(got), err, d)
					}
				}
				c.SetReadDeadline(time.Now().Add(-time.Millisecond))
				b := options.NewPacketBuffer()
				_, err = c.ReadPacket(b)
				b.Release()
				if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
					t.Errorf("deadline error=%v", err)
				}
			})
		}
	}
}

type gate102SniffConn struct {
	auditPacketConn
	payload []byte
}

func (c *gate102SniffConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	c.reads++
	_, err := b.Write(c.payload)
	return M.ParseSocksaddr("127.0.0.1:9999"), err
}
func TestGate102SniffPreservesDatagram(t *testing.T) {
	for _, size := range []int{0, 1, 16384, 16385, 32768, 60000, 65535} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			p := bytes.Repeat([]byte{0x7f}, size)
			c := &gate102SniffConn{payload: p}
			r := &Router{logger: logger.NOP()}
			metadata := &adapter.InboundContext{}
			action := &R.RuleActionSniff{Timeout: 50 * time.Millisecond, PacketSniffers: []sniff.PacketSniffer{sniff.DomainNameQuery}}
			_, packets, err := r.actionSniff(context.Background(), metadata, action, nil, c, nil, nil)
			defer func() {
				for _, p := range packets {
					p.Buffer.Release()
					N.PutPacketBuffer(p)
				}
			}()
			if err != nil || len(packets) != 1 {
				t.Fatalf("packets=%d err=%v", len(packets), err)
			}
			if !bytes.Equal(packets[0].Buffer.Bytes(), p) {
				t.Errorf("want=%d got=%d", size, packets[0].Buffer.Len())
			}
			if c.reads != 1 || len(c.deadlines) != 2 || !c.deadlines[1].IsZero() || metadata.SniffContext != nil {
				t.Errorf("state leaked: reads=%d deadlines=%v context=%v", c.reads, c.deadlines, metadata.SniffContext)
			}
		})
	}
}

// Exposing SyscallConn must not let packet-copy optimization bypass wrapper hooks.
type gate102HookedConn struct {
	*net.UDPConn
	reads, writes, closes int
}

func (c *gate102HookedConn) Read(p []byte) (int, error)  { c.reads++; return c.UDPConn.Read(p) }
func (c *gate102HookedConn) Write(p []byte) (int, error) { c.writes++; return c.UDPConn.Write(p) }
func (c *gate102HookedConn) Close() error                { c.closes++; return c.UDPConn.Close() }
func TestGate102WrapperHooks(t *testing.T) {
	origin, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	raw, err := net.Dial("udp4", origin.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &gate102HookedConn{UDPConn: raw.(*net.UDPConn)}
	c := newConnectedPacketConn(wrapped)
	if _, ok := bufio.CreatePacketReadWaiter(c); ok {
		t.Fatal("wrapper syscall bypass")
	}
	if _, ok := c.(N.ReaderWithUpstream); ok {
		t.Fatal("replaceable reader")
	}
	c.SetDeadline(time.Now().Add(time.Second))
	origin.SetDeadline(time.Now().Add(time.Second))
	b := buf.NewSize(1)
	b.WriteByte(42)
	if err = c.WritePacket(b, M.ParseSocksaddr("127.0.0.1:9")); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 65535)
	n, peer, err := origin.ReadFrom(data)
	if err != nil || n != 1 || data[0] != 42 {
		t.Fatalf("write n=%d err=%v", n, err)
	}
	for _, size := range []int{0, 60000} {
		payload := bytes.Repeat([]byte{43}, size)
		if _, err = origin.WriteTo(payload, peer); err != nil {
			t.Fatal(err)
		}
		b = N.NewReadWaitOptions(c, nil).NewPacketBuffer()
		_, err = c.ReadPacket(b)
		if err != nil || !bytes.Equal(b.Bytes(), payload) {
			t.Fatalf("read %d err=%v len=%d", size, err, b.Len())
		}
		b.Release()
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	if wrapped.reads != 2 || wrapped.writes != 1 || wrapped.closes != 1 {
		t.Fatalf("hooks: %+v", wrapped)
	}
}

func TestGate102TrackedClose(t *testing.T) {
	origin, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	raw, err := net.Dial("udp4", origin.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	manager := &ConnectionManager{logger: logger.NOP()}
	c := newConnectedPacketConn(manager.TrackConn(raw))
	if _, ok := bufio.CreatePacketReadWaiter(c); ok {
		t.Fatal("tracked connection bypassed")
	}
	if manager.Count() != 1 {
		t.Fatal("not tracked")
	}
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		b := N.NewReadWaitOptions(c, nil).NewPacketBuffer()
		defer b.Release()
		close(started)
		_, err := c.ReadPacket(b)
		done <- err
	}()
	<-started
	manager.CloseAll()
	select {
	case err = <-done:
		if err == nil {
			t.Fatal("closed read succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("close did not unblock read")
	}
	if manager.Count() != 0 {
		t.Fatal("tracking not removed")
	}
	b := buf.NewSize(1)
	b.WriteByte(1)
	if err = c.WritePacket(b, M.Socksaddr{}); err == nil {
		t.Fatal("closed write succeeded")
	}
}
