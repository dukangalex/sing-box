package route

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-quic/hysteria"
	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

type gate43TLS struct{ c *tls.Config }

func (g *gate43TLS) ServerName() string                   { return g.c.ServerName }
func (g *gate43TLS) SetServerName(s string)               { g.c.ServerName = s }
func (g *gate43TLS) NextProtos() []string                 { return g.c.NextProtos }
func (g *gate43TLS) SetNextProtos(s []string)             { g.c.NextProtos = s }
func (g *gate43TLS) HandshakeTimeout() time.Duration      { return 0 }
func (g *gate43TLS) SetHandshakeTimeout(time.Duration)    {}
func (g *gate43TLS) STDConfig() (*tls.Config, error)      { return g.c, nil }
func (g *gate43TLS) Client(c net.Conn) (aTLS.Conn, error) { return tls.Client(c, g.c), nil }
func (g *gate43TLS) Server(c net.Conn) (aTLS.Conn, error) { return tls.Server(c, g.c), nil }
func (g *gate43TLS) Clone() aTLS.Config                   { return &gate43TLS{g.c.Clone()} }
func (g *gate43TLS) Start() error                         { return nil }
func (g *gate43TLS) Close() error                         { return nil }
func gate43Cert(t *testing.T) (*gate43TLS, *gate43TLS) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, tm, tm, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &gate43TLS{&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}}, &gate43TLS{&tls.Config{ServerName: "localhost", RootCAs: roots, MinVersion: tls.VersionTLS13}}
}

type gate43Handler struct {
	result   chan error
	received chan struct{}
}

func (h gate43Handler) NewConnectionEx(ctx context.Context, c net.Conn, s, d M.Socksaddr, on N.CloseHandlerFunc) {
	c.Close()
}
func (h gate43Handler) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, s, d M.Socksaddr, on N.CloseHandlerFunc) {
	defer c.Close()
	// Initial nonempty frame establishes the flow; echo it before exercising sniff on the next empty frame.
	first := buf.NewPacket()
	dest, e := c.ReadPacket(first)
	if e != nil {
		first.Release()
		h.result <- e
		return
	}
	if e = c.WritePacket(first, dest); e != nil {
		h.result <- e
		return
	}
	router := &Router{logger: logger.NOP()}
	var meta adapter.InboundContext
	_, out, fatal := router.actionSniff(ctx, &meta, &R.RuleActionSniff{Timeout: time.Second}, nil, c, nil, nil)
	if fatal != nil {
		h.result <- fatal
		return
	}
	if len(out) != 1 {
		h.result <- fmt.Errorf("sniff returned %d buffers", len(out))
		return
	}
	if out[0].Buffer.Len() != 0 {
		out[0].Buffer.Release()
		h.result <- fmt.Errorf("nonempty sniff buffer")
		return
	}
	e = c.WritePacket(out[0].Buffer, out[0].Destination)
	if e != nil {
		h.result <- e
		return
	}
	b := buf.NewPacket()
	dest, e = c.ReadPacket(b)
	if e != nil {
		b.Release()
		h.result <- e
		return
	}
	if string(b.Bytes()) != "abc" {
		b.Release()
		h.result <- fmt.Errorf("unexpected following packet")
		return
	}
	e = c.WritePacket(b, dest)
	h.result <- e
	// A queued QUIC datagram is not a delivery acknowledgement. Keep the
	// server session alive until the client has received and checked all echoes.
	select {
	case <-h.received:
	case <-ctx.Done():
	}
}
func TestGate43NetworkSniffEmpty(t *testing.T) {
	for _, mode := range []string{"hysteria1", "hysteria2", "tuic-datagram", "tuic-stream"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			st, ct := gate43Cert(t)
			st.SetNextProtos([]string{"h3"})
			ct.SetNextProtos([]string{"h3"})
			pc, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer pc.Close()
			port := pc.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			addr := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), port)
			handler := gate43Handler{result: make(chan error, 1), received: make(chan struct{})}
			var client net.PacketConn
			if mode == "hysteria1" {
				svc, e := hysteria.NewService[int](hysteria.ServiceOptions{Context: ctx, Logger: logger.NOP(), SendBPS: 10000000, ReceiveBPS: 10000000, TLSConfig: st, UDPTimeout: 5 * time.Second, Handler: handler})
				if e != nil {
					t.Fatal(e)
				}
				svc.UpdateUsers([]int{1}, []string{"secret"})
				if e = svc.Start(pc); e != nil {
					t.Fatal(e)
				}
				defer svc.Close()
				cl, e := hysteria.NewClient(hysteria.ClientOptions{Context: ctx, Dialer: N.SystemDialer, Logger: logger.NOP(), ServerAddress: addr, SendBPS: 10000000, ReceiveBPS: 10000000, Password: "secret", TLSConfig: ct})
				if e != nil {
					t.Fatal(e)
				}
				defer cl.CloseWithError(io.EOF)
				target := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 12345)
				client, e = cl.ListenPacket(ctx, target)
				if e != nil {
					t.Fatal(e)
				}
			} else if mode == "hysteria2" {
				svc, e := hysteria2.NewService[int](hysteria2.ServiceOptions{Context: ctx, Logger: logger.NOP(), SendBPS: 10000000, ReceiveBPS: 10000000, TLSConfig: st, UDPTimeout: 5 * time.Second, Handler: handler})
				if e != nil {
					t.Fatal(e)
				}
				svc.UpdateUsers([]int{1}, []string{"secret"})
				if e = svc.Start(pc); e != nil {
					t.Fatal(e)
				}
				defer svc.Close()
				cl, e := hysteria2.NewClient(hysteria2.ClientOptions{Context: ctx, Dialer: N.SystemDialer, Logger: logger.NOP(), ServerAddress: addr, SendBPS: 10000000, ReceiveBPS: 10000000, Password: "secret", TLSConfig: ct})
				if e != nil {
					t.Fatal(e)
				}
				defer cl.CloseWithError(io.EOF)
				client, e = cl.ListenPacket(ctx)
				if e != nil {
					t.Fatal(e)
				}
			} else {
				svc, e := tuic.NewService[int](tuic.ServiceOptions{Context: ctx, Logger: logger.NOP(), TLSConfig: st, UDPTimeout: 5 * time.Second, Handler: handler})
				if e != nil {
					t.Fatal(e)
				}
				id := [16]byte{1, 2, 3}
				svc.UpdateUsers([]int{1}, [][16]byte{id}, []string{"secret"})
				if e = svc.Start(pc); e != nil {
					t.Fatal(e)
				}
				defer svc.Close()
				cl, e := tuic.NewClient(tuic.ClientOptions{Context: ctx, Dialer: N.SystemDialer, ServerAddress: addr, UUID: id, Password: "secret", TLSConfig: ct, UDPStream: mode == "tuic-stream"})
				if e != nil {
					t.Fatal(e)
				}
				defer cl.CloseWithError(io.EOF)
				client, e = cl.ListenPacket(ctx)
				if e != nil {
					t.Fatal(e)
				}
			}
			defer client.Close()
			client.SetDeadline(time.Now().Add(5 * time.Second))
			dest := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 12345)
			for _, p := range [][]byte{{9}, {}, {'a', 'b', 'c'}} {
				if _, e = client.WriteTo(p, dest.UDPAddr()); e != nil {
					t.Fatal(e)
				}
				b := make([]byte, 100)
				n, _, err := client.ReadFrom(b)
				if err != nil {
					select {
					case serverErr := <-handler.result:
						t.Fatalf("read size=%d err=%v server=%v", len(p), err, serverErr)
					default:
						t.Fatalf("read size=%d err=%v", len(p), err)
					}
				}
				if string(b[:n]) != string(p) {
					t.Fatalf("mismatch size=%d got=%d", len(p), n)
				}
				t.Logf("roundtrip %d bytes", n)
			}
			close(handler.received)
			if e = <-handler.result; e != nil {
				t.Fatal(e)
			}
		})
	}
}
