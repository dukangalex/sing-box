package tls

import (
	"context"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
)

func TestSecurityPinHandshakeLoopbackTCPDec16(t *testing.T) {
	valid, err := GenerateKeyPair(nil, nil, time.Now, "client.example")
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKeyPair(nil, nil, time.Now, "other.example")
	if err != nil {
		t.Fatal(err)
	}
	certDigest := sha256.Sum256(valid.Certificate[0])
	cert, err := x509.ParseCertificate(valid.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDigest := sha256.Sum256(public)
	cases := []struct {
		name   string
		pin    []byte
		keyPin bool
		auth   stdtls.ClientAuthType
		client *stdtls.Certificate
		accept bool
	}{
		{"cert-match", certDigest[:], false, stdtls.NoClientCert, valid, true},
		{"cert-mismatch", certDigest[:], false, stdtls.NoClientCert, other, false},
		{"cert-missing", certDigest[:], false, stdtls.NoClientCert, nil, false},
		{"key-match", keyDigest[:], true, stdtls.NoClientCert, valid, true},
		{"key-mismatch", keyDigest[:], true, stdtls.NoClientCert, other, false},
		{"optional-missing", certDigest[:], false, stdtls.VerifyClientCertIfGiven, nil, true},
		{"optional-mismatch", certDigest[:], false, stdtls.VerifyClientCertIfGiven, other, false},
		{"optional-key-match", keyDigest[:], true, stdtls.VerifyClientCertIfGiven, valid, true},
		{"optional-key-missing", keyDigest[:], true, stdtls.VerifyClientCertIfGiven, nil, true},
		{"explicit-required-match", certDigest[:], false, stdtls.RequireAndVerifyClientCert, valid, true},
		{"explicit-required-mismatch", certDigest[:], false, stdtls.RequireAndVerifyClientCert, other, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := option.InboundTLSOptions{Enabled: true, Insecure: true}
			if tc.keyPin {
				opts.ClientCertificatePublicKeySHA256 = badoption.Listable[[]byte]{tc.pin}
			} else {
				opts.ClientCertificateSHA256 = badoption.Listable[[]byte]{tc.pin}
			}
			opts.ClientAuthentication = option.ClientAuthType(tc.auth)
			conf, err := NewSTDServer(context.Background(), logger.NOP(), opts)
			if err != nil {
				t.Fatal(err)
			}
			serverCfg, err := conf.STDConfig()
			if err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			b, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			a, err := listener.Accept()
			if err != nil {
				b.Close()
				t.Fatal(err)
			}
			defer a.Close()
			defer b.Close()
			a.SetDeadline(time.Now().Add(10 * time.Second))
			b.SetDeadline(time.Now().Add(10 * time.Second))
			serverResult := make(chan error, 1)
			go func() { serverResult <- stdtls.Server(a, serverCfg).Handshake() }()
			cc := &stdtls.Config{ServerName: "server.example", InsecureSkipVerify: true, MinVersion: stdtls.VersionTLS12}
			if tc.client != nil {
				cc.GetClientCertificate = func(*stdtls.CertificateRequestInfo) (*stdtls.Certificate, error) { return tc.client, nil }
			}
			clientDone := make(chan struct{})
			go func() {
				defer close(clientDone)
				c := stdtls.Client(b, cc)
				if c.Handshake() == nil {
					var one [1]byte
					_, _ = c.Read(one[:])
				}
			}()
			serverErr := <-serverResult
			_ = a.Close()
			_ = b.Close()
			<-clientDone
			if ne, ok := serverErr.(net.Error); ok && ne.Timeout() {
				t.Fatalf("unexpected timeout, not an authentication result: %v", serverErr)
			}
			if (serverErr == nil) != tc.accept {
				t.Fatalf("server handshake error=%v expected accept=%v", serverErr, tc.accept)
			}
		})
	}
}
