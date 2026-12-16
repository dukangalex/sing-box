package libbox

import "github.com/sagernet/sing-box/common/tls"

// ConfigCheckResult is an additive gomobile-compatible result. Code, unlike
// Message, is selected by Go error identity, never by config or error text.
// Version permits consumers to reject an unsupported contract without healing.
type ConfigCheckResult struct {
	Version int32
	Code    string
	Message string
}

// CheckConfigDetailed uses the same real check once, then classifies its Go
// error before JNI erases the type. Existing CheckConfig API is unchanged.
func CheckConfigDetailed(configContent string) *ConfigCheckResult {
	err := CheckConfig(configContent)
	if err == nil {
		return &ConfigCheckResult{Version: 1, Code: "ok"}
	}
	code := tls.ClientAuthenticationPolicyErrorCode(err)
	if code == "" {
		code = "config_invalid"
	}
	return &ConfigCheckResult{Version: 1, Code: code, Message: err.Error()}
}
