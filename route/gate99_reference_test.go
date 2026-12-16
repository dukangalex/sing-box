package route

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
	"testing"
)

type g99Out struct {
	adapter.Outbound
	tag   string
	deps  []string
	calls []bool
}

func (o *g99Out) Tag() string                   { return o.tag }
func (o *g99Out) Type() string                  { return "fixture" }
func (o *g99Out) Dependencies() []string        { return o.deps }
func (o *g99Out) SetKeepIdleConnections(v bool) { o.calls = append(o.calls, v) }
func (o *g99Out) CloseIdleConnections()         {}

type g99RefOut struct {
	*g99Out
	out, dns []string
}

func (o *g99RefOut) References() ([]string, []string) { return o.out, o.dns }

type g99OM struct {
	adapter.OutboundManager
	all []adapter.Outbound
	def adapter.Outbound
}

func (m *g99OM) Outbounds() []adapter.Outbound { return m.all }
func (m *g99OM) Default() adapter.Outbound     { return m.def }
func (m *g99OM) Outbound(tag string) (adapter.Outbound, bool) {
	for _, o := range m.all {
		if o.Tag() == tag {
			return o, true
		}
	}
	return nil, false
}

type g99DNS struct {
	adapter.DNSTransport
	tag    string
	deps   []string
	resets int
}

func (d *g99DNS) Type() string           { return "fixture" }
func (d *g99DNS) Tag() string            { return d.tag }
func (d *g99DNS) Dependencies() []string { return d.deps }
func (d *g99DNS) Reset()                 { d.resets++ }

type g99TM struct {
	adapter.DNSTransportManager
	all []adapter.DNSTransport
}

func (m *g99TM) Transports() []adapter.DNSTransport { return m.all }
func (m *g99TM) Default() adapter.DNSTransport      { return nil }
func (m *g99TM) Transport(tag string) (adapter.DNSTransport, bool) {
	for _, d := range m.all {
		if d.Tag() == tag {
			return d, true
		}
	}
	return nil, false
}

type g99EM struct{ adapter.EndpointManager }

func (*g99EM) Endpoints() []adapter.Endpoint { return nil }

type g99IM struct{ adapter.InboundManager }

func (*g99IM) Inbounds() []adapter.Inbound { return nil }

type g99SM struct{ adapter.ServiceManager }

func (*g99SM) Services() []adapter.Service { return nil }

type g99CM struct {
	adapter.CertificateProviderManager
}

func (*g99CM) CertificateProviders() []adapter.CertificateProviderService { return nil }

type g99NM struct{ adapter.NetworkManager }

func (*g99NM) DefaultOptions() adapter.NetworkOptions { return adapter.NetworkOptions{} }

type g99HTTP struct {
	adapter.HTTPClientManager
	out, dns []string
}

func (h *g99HTTP) References() ([]string, []string) { return h.out, h.dns }
func TestGate99ReferenceGraphLifecycle(t *testing.T) {
	// Referrer replaces group-wide Dependencies: inactive member must not stay alive.
	leaf := &g99Out{tag: "leaf"}
	inactive := &g99Out{tag: "inactive"}
	group := &g99RefOut{g99Out: &g99Out{tag: "group", deps: []string{"leaf", "inactive"}}, out: []string{"leaf", "group"}, dns: []string{"dns-a"}}
	om := &g99OM{all: []adapter.Outbound{group, leaf, inactive}}
	a := &g99DNS{tag: "dns-a", deps: []string{"dns-b"}}
	b := &g99DNS{tag: "dns-b", deps: []string{"dns-a"}}
	tm := &g99TM{all: []adapter.DNSTransport{a, b}}
	h := &g99HTTP{out: []string{"group", "missing", "group"}}
	ctx := context.Background()
	ctx = service.ContextWith[adapter.OutboundManager](ctx, om)
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, tm)
	ctx = service.ContextWith[adapter.EndpointManager](ctx, &g99EM{})
	ctx = service.ContextWith[adapter.InboundManager](ctx, &g99IM{})
	ctx = service.ContextWith[adapter.ServiceManager](ctx, &g99SM{})
	ctx = service.ContextWith[adapter.CertificateProviderManager](ctx, &g99CM{})
	ctx = service.ContextWith[adapter.NetworkManager](ctx, &g99NM{})
	ctx = service.ContextWith[adapter.HTTPClientManager](ctx, h)
	m := &ReferenceManager{ctx: ctx, logger: log.NewNOPFactory().Logger(), domainResolvers: map[string]string{}}
	m.update()
	if !m.keepIdle[group] || !m.keepIdle[leaf] || m.keepIdle[inactive] || len(m.unreferencedTransports) != 0 {
		t.Fatal("graph expansion or inactive filtering wrong")
	}
	m.update()
	if len(leaf.calls) != 1 || len(inactive.calls) != 1 {
		t.Fatal("unchanged state re-emitted")
	}
	h.out = nil
	m.update()
	if m.keepIdle[group] || m.keepIdle[leaf] || a.resets != 1 || b.resets != 1 {
		t.Fatal("unreference transition not reset")
	}
	m.update()
	if a.resets != 1 || b.resets != 1 {
		t.Fatal("unreferenced DNS repeatedly reset")
	}
	h.out = []string{"group"}
	m.update()
	if !m.keepIdle[leaf] || len(m.unreferencedTransports) != 0 {
		t.Fatal("reference not restored")
	}
	// Ordinary non-Referrer dependencies still expand.
	group.out = []string{"leaf"}
	leaf.deps = []string{"inactive"}
	m.update()
	if !m.keepIdle[inactive] {
		t.Fatal("ordinary dependency lost")
	}
}

type g99OnDemand struct {
	adapter.OnDemandEndpoint
	calls []bool
}

func (e *g99OnDemand) SetKeepIdleConnections(v bool) { e.calls = append(e.calls, v) }
func TestGate99OnDemandRepeatedSuspend(t *testing.T) {
	m := &ReferenceManager{logger: log.NewNOPFactory().Logger()}
	e := &g99OnDemand{}
	for _, v := range []bool{true, true, false, false, true} {
		next := map[any]bool{}
		m.applyKeepIdle(next, idleTarget{value: e, keeper: e, keep: v})
		m.keepIdle = next
	}
	want := []bool{true, false, false, true}
	if len(e.calls) != len(want) {
		t.Fatalf("calls=%v", e.calls)
	}
	for i := range want {
		if e.calls[i] != want[i] {
			t.Fatalf("calls=%v", e.calls)
		}
	}
}
