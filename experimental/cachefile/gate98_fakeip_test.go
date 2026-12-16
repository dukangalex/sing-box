package cachefile

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
)

func gate98Open(t *testing.T, path string) *CacheFile {
	t.Helper()
	c := New(context.Background(), logger.NOP(), option.CacheFileOptions{Path: path, StoreFakeIP: true})
	if err := c.start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if c.DB != nil {
			_ = c.DB.Close()
		}
	})
	return c
}
func gate98Close(t *testing.T, c *CacheFile) {
	t.Helper()
	if err := c.DB.Close(); err != nil {
		t.Fatal(err)
	}
	c.DB = nil
}
func gate98Check(t *testing.T, c *CacheFile, a netip.Addr, d string, want bool) {
	t.Helper()
	got, ok := c.FakeIPLoad(a)
	if ok != want || (want && got != d) {
		t.Fatalf("reverse %v=%q,%v want %q,%v", a, got, ok, d, want)
	}
	ga, ok := c.FakeIPLoadDomain(d, a.Is6())
	if ok != want || (want && ga != a) {
		t.Fatalf("forward %s=%v,%v want %v,%v", d, ga, ok, a, want)
	}
}
func TestGate98CachePersistenceReset(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cache.db")
	c := gate98Open(t, p)
	a4 := netip.MustParseAddr("198.18.0.2")
	a6 := netip.MustParseAddr("fc00::2")
	for _, a := range []netip.Addr{a4, a6} {
		if err := c.FakeIPStore(a, "dual.example"); err != nil {
			t.Fatal(err)
		}
		gate98Check(t, c, a, "dual.example", true)
	}
	meta := &adapter.FakeIPMetadata{Inet4Range: netip.MustParsePrefix("198.18.0.0/24"), Inet6Range: netip.MustParsePrefix("fc00::/120"), Inet4Current: a4, Inet6Current: a6}
	if err := c.FakeIPSaveMetadata(meta); err != nil {
		t.Fatal(err)
	}
	gate98Close(t, c)
	c = gate98Open(t, p)
	for _, a := range []netip.Addr{a4, a6} {
		gate98Check(t, c, a, "dual.example", true)
	}
	if got := c.FakeIPMetadata(); got == nil || *got != *meta {
		t.Fatalf("metadata=%+v", got)
	}
	if err := c.FakeIPReset(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{a4, a6} {
		gate98Check(t, c, a, "dual.example", false)
	}
	gate98Close(t, c)
	c = gate98Open(t, p)
	for _, a := range []netip.Addr{a4, a6} {
		gate98Check(t, c, a, "dual.example", false)
	}
	if c.FakeIPMetadata() != nil {
		t.Fatal("reset metadata revived")
	}
}
func TestGate98RealStoreRestartAndRangeReset(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cache.db")
	c := gate98Open(t, p)
	start := func(c *CacheFile, r string) *fakeip.Store {
		ctx := service.ContextWith[adapter.CacheFile](context.Background(), c)
		s, e := fakeip.NewStore(ctx, logger.NOP(), netip.MustParsePrefix(r), netip.MustParsePrefix("fc00::/120"))
		if e != nil {
			t.Fatal(e)
		}
		if e = s.Start(); e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := start(c, "198.18.0.0/24")
	a4, e := s.Create("restart.example", false)
	if e != nil {
		t.Fatal(e)
	}
	a6, e := s.Create("restart.example", true)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	gate98Close(t, c)
	c = gate98Open(t, p)
	s = start(c, "198.18.0.0/24")
	for _, a := range []netip.Addr{a4, a6} {
		got, e := s.Create("restart.example", a.Is6())
		if e != nil || got != a {
			t.Fatalf("restart %v %v", got, e)
		}
		d, ok := s.Lookup(a)
		if !ok || d != "restart.example" {
			t.Fatal("lookup lost")
		}
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	gate98Close(t, c)
	c = gate98Open(t, p)
	s = start(c, "198.19.0.0/24")
	for _, a := range []netip.Addr{a4, a6} {
		gate98Check(t, c, a, "restart.example", false)
	}
	a, e := s.Create("new.example", false)
	if e != nil || !netip.MustParsePrefix("198.19.0.0/24").Contains(a) {
		t.Fatalf("range %v %v", a, e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	gate98Close(t, c)
	c = gate98Open(t, p)
	gate98Check(t, c, a, "new.example", true)
}
func TestGate98CacheSmallPoolRestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cache.db")
	c := gate98Open(t, p)
	for round := 0; round < 3; round++ {
		ctx := service.ContextWith[adapter.CacheFile](context.Background(), c)
		s, e := fakeip.NewStore(ctx, logger.NOP(), netip.MustParsePrefix("198.18.0.0/29"), netip.MustParsePrefix("fc00::/125"))
		if e != nil {
			t.Fatal(e)
		}
		if e = s.Start(); e != nil {
			t.Fatal(e)
		}
		for i := 0; i < 20; i++ {
			for _, v6 := range []bool{false, true} {
				d := fmt.Sprintf("r%d-%d.example", round, i)
				a, e := s.Create(d, v6)
				if e != nil {
					t.Fatal(e)
				}
				gate98Check(t, c, a, d, true)
			}
		}
		if e = s.Close(); e != nil {
			t.Fatal(e)
		}
		gate98Close(t, c)
		c = gate98Open(t, p)
		// Both in-memory indexes must agree with the persisted bijection after eviction and reload.
		for a, d := range c.fakeIPDomain {
			gate98Check(t, c, a, d, true)
		}
		for d, a := range c.fakeIPAddress4 {
			gate98Check(t, c, a, d, true)
		}
		for d, a := range c.fakeIPAddress6 {
			gate98Check(t, c, a, d, true)
		}
	}
}

// Simulates loss of Store.Close, not kernel/power-loss durability: bbolt itself is closed cleanly.
func TestGate98CacheReservationWithoutStoreClose(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cache.db")
	c := gate98Open(t, p)
	start := func(c *CacheFile) *fakeip.Store {
		ctx := service.ContextWith[adapter.CacheFile](context.Background(), c)
		s, e := fakeip.NewStore(ctx, logger.NOP(), netip.MustParsePrefix("198.18.0.0/24"), netip.MustParsePrefix("fc00::/120"))
		if e != nil {
			t.Fatal(e)
		}
		if e = s.Start(); e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := start(c)
	seen := map[netip.Addr]bool{}
	for i := 0; i < 5; i++ {
		for _, v6 := range []bool{false, true} {
			a, e := s.Create(fmt.Sprintf("before%d.example", i), v6)
			if e != nil {
				t.Fatal(e)
			}
			seen[a] = true
		}
	}
	meta := c.FakeIPMetadata()
	if meta == nil {
		t.Fatal("reservation not persisted")
	}
	gate98Close(t, c)
	c = gate98Open(t, p)
	s = start(c)
	for i := 0; i < 5; i++ {
		for _, v6 := range []bool{false, true} {
			a, e := s.Create(fmt.Sprintf("after%d.example", i), v6)
			if e != nil {
				t.Fatal(e)
			}
			if seen[a] {
				t.Fatalf("reserved address reused after missing close: %s", a)
			}
			gate98Check(t, c, a, fmt.Sprintf("after%d.example", i), true)
		}
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
}
