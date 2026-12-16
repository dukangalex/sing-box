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

func TestSecurityPinHandshakeDec16(t *testing.T) {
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
			a, b := net.Pipe()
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

// Explicit non-verifying modes must not silently bypass a configured pin.
func TestSecurityRejectPinWithNonVerifyingAuthDec16(t *testing.T) {
	for _, mode := range []stdtls.ClientAuthType{stdtls.RequestClientCert, stdtls.RequireAnyClientCert} {
		for _, keyPin := range []bool{false, true} {
			opts := option.InboundTLSOptions{Enabled: true, Insecure: true, ClientAuthentication: option.ClientAuthType(mode)}
			pin := make([]byte, 32)
			if keyPin {
				opts.ClientCertificatePublicKeySHA256 = badoption.Listable[[]byte]{pin}
			} else {
				opts.ClientCertificateSHA256 = badoption.Listable[[]byte]{pin}
			}
			if _, err := NewSTDServer(context.Background(), logger.NOP(), opts); err == nil {
				t.Fatalf("non-verifying mode %v with keyPin=%v accepted", mode, keyPin)
			}
		}
	}
}

// Non-verifying modes remain available when no pins are configured.
func TestSecurityUnpinnedClientAuthModesDec16(t *testing.T) {
	for _, mode := range []stdtls.ClientAuthType{stdtls.NoClientCert, stdtls.RequestClientCert, stdtls.RequireAnyClientCert} {
		cfg, e := NewSTDServer(context.Background(), logger.NOP(), option.InboundTLSOptions{Enabled: true, Insecure: true, ClientAuthentication: option.ClientAuthType(mode)})
		if e != nil {
			t.Fatalf("mode %v unexpectedly rejected: %v", mode, e)
		}
		std, e := cfg.STDConfig()
		if e != nil || std.ClientAuth != mode {
			t.Fatalf("mode %v changed: %v %v", mode, std, e)
		}
	}
}
