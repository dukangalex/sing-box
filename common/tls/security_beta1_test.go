package tls

import (
	"context"
	stdtls "crypto/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	"strings"
	"testing"
)

func TestClientPublicKeyAuthSecurityBeta1(t *testing.T) {
	pin := badoption.Listable[[]byte]{make([]byte, 32)}
	opts := option.InboundTLSOptions{Enabled: true, Insecure: true, ClientCertificatePublicKeySHA256: pin}
	cfg, err := NewSTDServer(context.Background(), logger.NOP(), opts)
	if err != nil {
		t.Fatal(err)
	}
	std, err := cfg.STDConfig()
	if err != nil {
		t.Fatal(err)
	}
	if std.ClientAuth != stdtls.RequireAnyClientCert || std.VerifyPeerCertificate == nil {
		t.Fatalf("pin authentication not enforced: %v", std.ClientAuth)
	}
	if err = std.VerifyPeerCertificate(nil, nil); err == nil {
		t.Fatal("missing client certificate accepted")
	}
	opts.ClientCertificate = badoption.Listable[string]{"certificate"}
	_, err = NewSTDServer(context.Background(), logger.NOP(), opts)
	if err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("expected conflict, got %v", err)
	}
}

func TestClientCertHashAuthSecurityBeta1(t *testing.T) {
	pin := badoption.Listable[[]byte]{make([]byte, 32)}
	opts := option.InboundTLSOptions{Enabled: true, Insecure: true, ClientCertificateSHA256: pin}
	cfg, err := NewSTDServer(context.Background(), logger.NOP(), opts)
	if err != nil {
		t.Fatal(err)
	}
	std, err := cfg.STDConfig()
	if err != nil {
		t.Fatal(err)
	}
	if std.ClientAuth != stdtls.RequireAnyClientCert || std.VerifyPeerCertificate == nil {
		t.Fatalf("certificate hash authentication not enforced: %v", std.ClientAuth)
	}
	if err = std.VerifyPeerCertificate(nil, nil); err == nil {
		t.Fatal("missing client certificate accepted")
	}
	opts.ClientCertificate = badoption.Listable[string]{"certificate"}
	_, err = NewSTDServer(context.Background(), logger.NOP(), opts)
	if err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("expected conflict, got %v", err)
	}
}
