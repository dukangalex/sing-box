package hysteria2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"github.com/sagernet/sing/common/buf"
	SB "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"
)

type gateTLS struct{ c *tls.Config }

func (g *gateTLS) ServerName() string                   { return g.c.ServerName }
func (g *gateTLS) SetServerName(s string)               { g.c.ServerName = s }
func (g *gateTLS) NextProtos() []string                 { return g.c.NextProtos }
func (g *gateTLS) SetNextProtos(p []string)             { g.c.NextProtos = p }
func (g *gateTLS) HandshakeTimeout() time.Duration      { return 0 }
func (g *gateTLS) SetHandshakeTimeout(time.Duration)    {}
func (g *gateTLS) STDConfig() (*tls.Config, error)      { return g.c, nil }
func (g *gateTLS) Client(c net.Conn) (aTLS.Conn, error) { return tls.Client(c, g.c), nil }
func (g *gateTLS) Server(c net.Conn) (aTLS.Conn, error) { return tls.Server(c, g.c), nil }
func (g *gateTLS) Clone() aTLS.Config                   { return &gateTLS{g.c.Clone()} }
func (g *gateTLS) Start() error                         { return nil }
func (g *gateTLS) Close() error                         { return nil }

type gateEcho struct{}

func (gateEcho) NewConnectionEx(ctx context.Context, c net.Conn, s, d M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer c.Close()
	_, _ = c.Write([]byte("tcp-ack"))
}
func (gateEcho) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, s, d M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer c.Close()
	for {
		b := buf.NewSize(65535)
		dest, err := c.ReadPacket(b)
		if err != nil {
			b.Release()
			return
		}
		if err = c.WritePacket(b, dest); err != nil {
			return
		}
	}
}
func gateCert(t *testing.T) (*gateTLS, *gateTLS) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return &gateTLS{&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}}, &gateTLS{&tls.Config{ServerName: "localhost", RootCAs: roots, MinVersion: tls.VersionTLS13}}
}

type gate42WaitEcho struct{}

func (gate42WaitEcho) NewConnectionEx(ctx context.Context, c net.Conn, s, d M.Socksaddr, on N.CloseHandlerFunc) {
	c.Close()
}
func (gate42WaitEcho) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, s, d M.Socksaddr, on N.CloseHandlerFunc) {
	defer c.Close()
	w, ok := SB.CreatePacketReadWaiter(c)
	if !ok {
		return
	}
	w.InitializeReadWaiter(N.ReadWaitOptions{})
	for {
		b, a, e := w.WaitReadPacket()
		if e != nil {
			return
		}
		if e = c.WritePacket(b, a); e != nil {
			return
		}
	}
}
func gate42Exchange(t *testing.T, c net.PacketConn) {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	dest := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 12345)
	for _, p := range [][]byte{{9}, {}, {1, 2, 3}, make([]byte, 1200), make([]byte, 4096)} {
		n, e := c.WriteTo(p, dest.UDPAddr())
		if e != nil || n != len(p) {
			t.Fatalf("write %d: n=%d error=%v", len(p), n, e)
		}
		b := make([]byte, 65535)
		n, a, e := c.ReadFrom(b)
		if e != nil || !bytes.Equal(p, b[:n]) {
			t.Fatalf("read %d: n=%d addr=%v err=%v", len(p), n, a, e)
		}
		t.Logf("roundtrip=%d", n)
	}
}

func TestGate42Loopback(t *testing.T) {
	for _, mode := range []string{"readpacket", "waiter", "server-disabled", "client-disabled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			st, ct := gateCert(t)
			var h ServerHandler = gateEcho{}
			if mode == "waiter" {
				h = gate42WaitEcho{}
			}
			svc, e := NewService[int](ServiceOptions{Context: ctx, Logger: logger.NOP(), SendBPS: 10000000, ReceiveBPS: 10000000, TLSConfig: st, UDPDisabled: mode == "server-disabled", UDPTimeout: 5 * time.Second, Handler: h})
			if e != nil {
				t.Fatal(e)
			}
			svc.UpdateUsers([]int{1}, []string{"secret"})
			pc, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer pc.Close()
			if e = svc.Start(pc); e != nil {
				t.Fatal(e)
			}
			defer svc.Close()
			port := pc.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			cl, e := NewClient(ClientOptions{Context: ctx, Dialer: N.SystemDialer, Logger: logger.NOP(), ServerAddress: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), port), SendBPS: 10000000, ReceiveBPS: 10000000, Password: "secret", TLSConfig: ct, UDPDisabled: mode == "client-disabled"})
			if e != nil {
				t.Fatal(e)
			}
			defer cl.CloseWithError(errors.New("done"))
			c, e := cl.ListenPacket(ctx)
			if mode == "server-disabled" || mode == "client-disabled" {
				if e == nil {
					c.Close()
					t.Fatal("UDP was not rejected")
				}
				t.Logf("disabled rejected: %v", e)
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			gate42Exchange(t, c)
		})
	}
}
