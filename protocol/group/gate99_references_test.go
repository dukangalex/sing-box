package group

import (
	"github.com/sagernet/sing-box/adapter"
	"testing"
)

func TestGate99GroupReferences(t *testing.T) {
	a := &stubOutbound{tag: "entry-a"}
	b := &stubOutbound{tag: "entry-b"}
	s := &Selector{tags: []string{"entry-a", "entry-b"}}
	check := func(o []string, d []string, want ...string) {
		t.Helper()
		if len(d) != 0 || len(o) != len(want) {
			t.Fatalf("o=%v dns=%v want=%v", o, d, want)
		}
		for i := range want {
			if o[i] != want[i] {
				t.Fatalf("o=%v want=%v", o, want)
			}
		}
	}
	o, d := s.References()
	check(o, d, "entry-a")
	s.selected.Store(adapter.Outbound(b))
	o, d = s.References()
	check(o, d, "entry-b")
	u := &URLTest{}
	o, d = u.References()
	check(o, d)
	u.group = &URLTestGroup{}
	u.group.selectedOutboundTCP.Store(a)
	u.group.selectedOutboundUDP.Store(b)
	o, d = u.References()
	check(o, d, "entry-a", "entry-b")
	u.group.selectedOutboundUDP.Store(a)
	o, d = u.References()
	check(o, d, "entry-a")
}
