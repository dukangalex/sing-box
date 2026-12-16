package httpclient

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
	"reflect"
	"sync"
	"testing"
)

type g99Outbound struct {
	adapter.Outbound
	tag string
}

func (o *g99Outbound) Tag() string { return o.tag }

type g99OutboundManager struct {
	adapter.OutboundManager
	def adapter.Outbound
}

func (m *g99OutboundManager) Default() adapter.Outbound { return m.def }
func TestGate99HTTPReferences(t *testing.T) {
	om := &g99OutboundManager{def: &g99Outbound{tag: "default-a"}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), om)
	m := &Manager{ctx: ctx, managedTransports: []*ManagedTransport{{detour: "entry", domainResolver: "dns-a", defaultOutbound: true}, {defaultOutbound: true, domainResolver: "dns-b"}, {}}}
	assert := func(want []string) {
		t.Helper()
		o, d := m.References()
		if !reflect.DeepEqual(o, want) || !reflect.DeepEqual(d, []string{"dns-a", "dns-b"}) {
			t.Fatalf("out=%v dns=%v", o, d)
		}
	}
	assert([]string{"entry", "default-a"})
	om.def = &g99Outbound{tag: "default-b"}
	assert([]string{"entry", "default-b"})
	om.def = nil
	assert([]string{"entry"})
	m.ctx = context.Background()
	assert([]string{"entry"})
	// Concurrent readers exercise the actual manager lock; no concurrent direct field mutation.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				m.References()
			}
		})
	}
	wg.Wait()
}
