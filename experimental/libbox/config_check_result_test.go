//go:build with_utls

package libbox

import (
	"encoding/json"
	"testing"
)

func TestConfigCheckDetailedUntrustedText(t *testing.T) {
	messages := []string{"client authentication is unavailable in reality", "client certificate pins require verify-if-given or require-and-verify client authentication", "client certificate pins conflict with client_certificate or client_certificate_path"}
	for _, msg := range messages {
		for _, kind := range []string{"inbounds", "outbounds"} {
			raw, _ := json.Marshal(map[string]any{kind: []any{map[string]any{"type": msg}}})
			result := CheckConfigDetailed(string(raw))
			if result.Version != 1 || result.Code != "config_invalid" || result.Message == "" {
				t.Fatalf("forged %+v", result)
			}
			legacy := CheckConfig(string(raw))
			if legacy == nil || legacy.Error() != result.Message {
				t.Fatal("legacy error changed")
			}
		}
	}
	result := CheckConfigDetailed(`{}`)
	if result.Code != "ok" || result.Message != "" {
		t.Fatalf("empty config: %+v", result)
	}
}

func TestConfigCheckDetailedTLSIdentity(t *testing.T) {
	const pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	reality := map[string]any{"enabled": true, "handshake": map[string]any{"server": "127.0.0.1", "server_port": 443}, "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": []string{"1234"}}
	cases := []struct {
		name string
		tls  map[string]any
		code string
	}{
		{"request-pin", map[string]any{"enabled": true, "insecure": true, "client_authentication": "request", "client_certificate_sha256": []string{pin}}, "tls_client_pin_mode"},
		{"any-pin", map[string]any{"enabled": true, "insecure": true, "client_authentication": "require-any", "client_certificate_public_key_sha256": []string{pin}}, "tls_client_pin_mode"},
		{"ca-pin", map[string]any{"enabled": true, "insecure": true, "client_certificate": []string{"not-a-cert"}, "client_certificate_sha256": []string{pin}}, "tls_client_pin_ca_conflict"},
		{"reality-pin", map[string]any{"enabled": true, "server_name": "example.com", "reality": reality, "client_certificate_sha256": []string{pin}}, "tls_reality_client_auth"},
		{"reality-auth", map[string]any{"enabled": true, "server_name": "example.com", "reality": reality, "client_authentication": "request"}, "tls_reality_client_auth"},
		{"reality-plain", map[string]any{"enabled": true, "server_name": "example.com", "reality": reality}, "ok"},
		{"optional-pin", map[string]any{"enabled": true, "insecure": true, "client_authentication": "verify-if-given", "client_certificate_sha256": []string{pin}}, "ok"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"inbounds": []any{map[string]any{"type": "trojan", "listen": "127.0.0.1", "listen_port": 0, "users": []any{map[string]any{"password": "test-only"}}, "tls": tc.tls}}, "outbounds": []any{map[string]any{"type": "direct"}}})
			result := CheckConfigDetailed(string(raw))
			legacy := CheckConfig(string(raw))
			if result.Version != 1 || result.Code != tc.code {
				t.Fatalf("%+v", result)
			}
			if legacy == nil {
				if result.Message != "" {
					t.Fatal("success with message")
				}
			} else if result.Message != legacy.Error() {
				t.Fatal("legacy changed")
			}
		})
	}
}
