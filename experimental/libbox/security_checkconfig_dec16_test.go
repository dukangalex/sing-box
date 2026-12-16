//go:build with_utls

package libbox

import (
  "encoding/base64"
  "encoding/json"
  "fmt"
  "strings"
  "testing"
)

// Test the actual Go libbox entrypoint; Android JNI/UI is a separate acceptance boundary.
func TestSecurityCheckConfigTLSDec16(t *testing.T) {
  pin := base64.StdEncoding.EncodeToString(make([]byte,32))
  realityKey := base64.RawURLEncoding.EncodeToString(make([]byte,32))
  reality := map[string]any{"enabled":true,"handshake":map[string]any{"server":"127.0.0.1","server_port":443},"private_key":realityKey,"short_id":[]string{"1234"}}
  tests := []struct{name string; tls map[string]any; want string}{
    {"request-pin",map[string]any{"enabled":true,"insecure":true,"client_authentication":"request","client_certificate_sha256":[]string{pin}},"client certificate pins require verify-if-given or require-and-verify client authentication"},
    {"require-any-key-pin",map[string]any{"enabled":true,"insecure":true,"client_authentication":"require-any","client_certificate_public_key_sha256":[]string{pin}},"client certificate pins require verify-if-given or require-and-verify client authentication"},
    {"ca-and-pin",map[string]any{"enabled":true,"insecure":true,"client_certificate":[]string{"not-a-cert"},"client_certificate_sha256":[]string{pin}},"client certificate pins conflict with client_certificate or client_certificate_path"},
    {"reality-pin",map[string]any{"enabled":true,"server_name":"example.com","reality":reality,"client_certificate_sha256":[]string{pin}},"client authentication is unavailable in reality"},
    {"reality-auth",map[string]any{"enabled":true,"server_name":"example.com","reality":reality,"client_authentication":"request"},"client authentication is unavailable in reality"},
    {"reality-plain",map[string]any{"enabled":true,"server_name":"example.com","reality":reality},""},
    {"optional-pin",map[string]any{"enabled":true,"insecure":true,"client_authentication":"verify-if-given","client_certificate_sha256":[]string{pin}},""},
  }
  for _,tc:=range tests { t.Run(tc.name,func(t *testing.T){
    config:=map[string]any{"inbounds":[]any{map[string]any{"type":"trojan","listen":"127.0.0.1","listen_port":0,"users":[]any{map[string]any{"password":"test-only"}},"tls":tc.tls}},"outbounds":[]any{map[string]any{"type":"direct","tag":"direct"}}}
    raw,err:=json.Marshal(config); if err!=nil {t.Fatal(err)}
    err=CheckConfig(string(raw)); t.Logf("CheckConfig error: %v",err)
    if tc.want=="" && err!=nil {t.Fatalf("wanted valid config: %v",err)}
    if tc.want!="" && (err==nil || !strings.Contains(fmt.Sprint(err),tc.want)) {t.Fatalf("want %q, got %v",tc.want,err)}
  }) }
}
