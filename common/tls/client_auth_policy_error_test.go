package tls

import (
	"errors"
	"fmt"
	E "github.com/sagernet/sing/common/exceptions"
	"testing"
)

func TestClientAuthenticationPolicyErrorIdentity(t *testing.T) {
	for _, code := range []string{"tls_client_pin_mode", "tls_client_pin_ca_conflict", "tls_reality_client_auth"} {
		original := newClientAuthenticationPolicyError(code, "client authentication is unavailable in reality")
		for _, err := range []error{original, fmt.Errorf("outer: %w", original), E.Cause(original, "initialize inbound[3]"), E.Cause(E.Cause(original, "tls"), "initialize inbound[3]"), errors.Join(errors.New("other"), original), E.Errors(errors.New("other"), original)} {
			if got := ClientAuthenticationPolicyErrorCode(err); got != code {
				t.Fatalf("wrapped %T: got %q", err, got)
			}
		}
	}
	for _, err := range []error{nil, errors.New("client authentication is unavailable in reality"), errors.New("initialize inbound[0]: client authentication is unavailable in reality"), fmt.Errorf("decode config: %w", errors.New("client authentication is unavailable in reality"))} {
		if got := ClientAuthenticationPolicyErrorCode(err); got != "" {
			t.Fatalf("text forged code %q", got)
		}
	}
}
