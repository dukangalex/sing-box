package dns

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
	"testing"
)

type gate104Set struct {
	adapter.RuleSet
	metadata adapter.RuleSetMetadata
}

func (s gate104Set) Metadata() adapter.RuleSetMetadata { return s.metadata }

type gate104Router struct {
	adapter.Router
	metadata adapter.RuleSetMetadata
}

func (r gate104Router) RuleSet(tag string) (adapter.RuleSet, bool) {
	return gate104Set{metadata: r.metadata}, tag == "dynamic"
}

// Calls the actual DNS router validator. Only metadata lookup is a fixture.
func TestGate104DNSUpdateModes(t *testing.T) {
	pureIP := adapter.RuleSetMetadata{ContainsIPCIDRRule: true}
	domain := adapter.RuleSetMetadata{ContainsNonIPCIDRRule: true}
	query := adapter.RuleSetMetadata{ContainsDNSQueryTypeRule: true, ContainsNonIPCIDRRule: true}
	mixed := adapter.RuleSetMetadata{ContainsIPCIDRRule: true, ContainsNonIPCIDRRule: true}
	for _, tc := range []struct {
		name                     string
		started, legacy, closing bool
		before, after            adapter.RuleSetMetadata
		wantError                bool
	}{
		{"before-start-selects-legacy", false, false, false, domain, pureIP, false},
		{"modern-rejects-late-pure-IP", true, false, false, domain, pureIP, true},
		{"modern-domain-update", true, false, false, domain, domain, false},
		{"modern-query-update", true, false, false, domain, query, false},
		{"modern-rejects-late-mixed-legacy", true, false, false, domain, mixed, true},
		{"legacy-rejects-query-mode-switch", true, true, false, pureIP, query, true},
		{"legacy-keeps-compatible-pure-IP", true, true, false, pureIP, pureIP, false},
		{"closing-does-not-reconfigure", true, false, true, domain, pureIP, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules, err := json.UnmarshalExtended[[]option.DNSRule]([]byte(`[{"rule_set":["dynamic"],"action":"route"}]`))
			require.NoError(t, err)
			ctx := service.ContextWith[adapter.Router](context.Background(), gate104Router{metadata: tc.before})
			r := &Router{ctx: ctx, rawRules: rules, started: tc.started, legacyDNSMode: tc.legacy, closing: tc.closing}
			err = r.ValidateRuleSetMetadataUpdate("dynamic", tc.after)
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.legacy, r.legacyDNSMode, "validation must not commit a DNS mode change")
		})
	}
}
