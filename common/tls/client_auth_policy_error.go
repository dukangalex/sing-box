package tls

import "errors"

// clientAuthenticationPolicyError is constructed only at the three server TLS
// trust-policy checks. Error text (including config-controlled text) is never a
// source of classification. Keep Error() unchanged for legacy callers.
type clientAuthenticationPolicyError struct{ code, message string }

func (e *clientAuthenticationPolicyError) Error() string { return e.message }
func newClientAuthenticationPolicyError(code, message string) error {
	return &clientAuthenticationPolicyError{code: code, message: message}
}

// ClientAuthenticationPolicyErrorCode preserves classification through ordinary
// and multi-cause Go wrappers, before the gomobile error-to-string boundary.
func ClientAuthenticationPolicyErrorCode(err error) string {
	var policy *clientAuthenticationPolicyError
	if errors.As(err, &policy) {
		return policy.code
	}
	return ""
}
