package hysteria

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
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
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
func TestGate38HysteriaV1RealLoopback(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		clientLimit, serverLimit       int64
		serverDisabled, clientDisabled bool
	}{
		{"patched-patched", 1200, 1200, false, false}, {"patched-default", 1200, 0, false, false}, {"default-patched", 0, 1200, false, false}, {"both-default", 0, 0, false, false}, {"server-udp-disabled", 1200, 1200, true, false}, {"client-udp-disabled", 1200, 1200, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			st, ct := gateCert(t)
			svc, e := NewService[int](ServiceOptions{Context: ctx, Logger: logger.NOP(), SendBPS: 10000000, ReceiveBPS: 10000000, TLSConfig: st, UDPDisabled: tc.serverDisabled, UDPTimeout: time.Second * 10, Handler: gateEcho{}})
			if e != nil {
				t.Fatal(e)
			}
			svc.quicConfig.MaxDatagramFrameSize = tc.serverLimit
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
			ap := pc.LocalAddr().(*net.UDPAddr).AddrPort()
			client, e := NewClient(ClientOptions{Context: ctx, Dialer: N.SystemDialer, Logger: logger.NOP(), ServerAddress: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), ap.Port()), SendBPS: 10000000, ReceiveBPS: 10000000, Password: "secret", TLSConfig: ct, UDPDisabled: tc.clientDisabled})
			if e != nil {
				t.Fatal(e)
			}
			client.quicConfig.MaxDatagramFrameSize = tc.clientLimit
			defer client.CloseWithError(errors.New("test done"))
			dest := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 12345)
			c, e := client.ListenPacket(ctx, dest)
			if tc.serverDisabled || tc.clientDisabled {
				if e == nil {
					c.Close()
					t.Fatal("UDP unexpectedly enabled")
				}
				t.Logf("UDP rejected as expected: %v", e)
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(12 * time.Second))
			for _, size := range []int{0, 1, 1000, 1173, 1174, 1175, 1180, 1200, 4096, 32000, 60000} {
				t.Run(fmt.Sprint(size), func(t *testing.T) {
					p := make([]byte, size)
					for i := range p {
						p[i] = byte(i % 251)
					}
					n, e := c.WriteTo(p, dest.UDPAddr())
					if e != nil {
						t.Fatalf("write size=%d n=%d: %v", size, n, e)
					}
					b := make([]byte, 65535)
					n, _, e = c.ReadFrom(b)
					if e != nil {
						t.Fatalf("read size=%d: %v", size, e)
					}
					if !bytes.Equal(p, b[:n]) {
						t.Fatalf("mismatch expected=%d got=%d", size, n)
					}
					t.Logf("payload roundtrip %d bytes", size)
				})
			}
		})
	}
}

func TestGate38ZeroReadPacket(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	c := &udpPacketConn{ctx: ctx, data: make(chan *udpMessage, 1)}
	m := allocMessage()
	m.host = "127.0.0.1"
	m.port = 12345
	m.fragmentTotal = 1
	m.data = buf.As([]byte{})
	c.data <- m
	b := buf.NewSize(100)
	defer b.Release()
	_, err := c.ReadPacket(b)
	if err != nil {
		t.Fatalf("expected empty packet without error, got %v", err)
	}
	t.Logf("empty packet ReadPacket returns %v", err)
}
