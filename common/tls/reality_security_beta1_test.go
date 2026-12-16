//go:build with_utls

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

func TestRealityRejectsClientAuthenticationBeta1(t *testing.T) {
	cases := []option.InboundTLSOptions{
		{ClientAuthentication: option.ClientAuthType(stdtls.RequireAnyClientCert)},
		{ClientCertificate: badoption.Listable[string]{"client certificate"}},
		{ClientCertificatePath: badoption.Listable[string]{"client.pem"}},
		{ClientCertificateSHA256: badoption.Listable[[]byte]{make([]byte, 32)}},
		{ClientCertificatePublicKeySHA256: badoption.Listable[[]byte]{make([]byte, 32)}},
	}
	for _, opts := range cases {
		_, err := NewRealityServer(context.Background(), logger.NOP(), opts)
		if err == nil || !strings.Contains(err.Error(), "client authentication is unavailable") {
			t.Fatalf("expected authentication rejection, got %v", err)
		}
	}
}
