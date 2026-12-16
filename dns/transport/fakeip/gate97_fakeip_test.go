package fakeip

import (
	"context"
	"fmt"
	"github.com/sagernet/sing/common/logger"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func gate97Store(t *testing.T, v4, v6 string) *Store {
	t.Helper()
	var a, b netip.Prefix
	if v4 != "" {
		a = netip.MustParsePrefix(v4)
	}
	if v6 != "" {
		b = netip.MustParsePrefix(v6)
	}
	s, e := NewStore(context.Background(), logger.NOP(), a, b)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
func gate97Consistent(t *testing.T, s *MemoryStorage) {
	t.Helper()
	s.addressAccess.RLock()
	s.domainAccess.RLock()
	defer s.addressAccess.RUnlock()
	defer s.domainAccess.RUnlock()
	for a, d := range s.addressCache {
		m := s.domainCache4
		if a.Is6() {
			m = s.domainCache6
		}
		if m[d] != a {
			t.Fatalf("reverse mismatch %s %s", a, d)
		}
	}
	for _, m := range []map[string]netip.Addr{s.domainCache4, s.domainCache6} {
		for d, a := range m {
			if s.addressCache[a] != d {
				t.Fatalf("forward mismatch %s %s", d, a)
			}
		}
	}
}
func TestGate97FakeIPConcurrentSameDomain(t *testing.T) {
	s := gate97Store(t, "198.18.0.0/24", "fd00::/120")
	for _, v6 := range []bool{false, true} {
		var wg sync.WaitGroup
		addresses := make(chan netip.Addr, 64)
		errs := make(chan error, 64)
		start := make(chan struct{})
		for range 64 {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; a, e := s.Create("same.invalid", v6); addresses <- a; errs <- e }()
		}
		close(start)
		wg.Wait()
		close(addresses)
		close(errs)
		for e := range errs {
			if e != nil {
				t.Fatal(e)
			}
		}
		var first netip.Addr
		for a := range addresses {
			if !first.IsValid() {
				first = a
			}
			if a != first {
				t.Fatal("duplicate same-domain allocation")
			}
			if d, ok := s.Lookup(a); !ok || d != "same.invalid" {
				t.Fatal("lookup missing")
			}
		}
	}
	gate97Consistent(t, s.storage.(*MemoryStorage))
}
func TestGate97FakeIPWrapAndConcurrentCreate(t *testing.T) {
	s := gate97Store(t, "198.18.0.0/29", "fd00::/125")
	for round := range 20 {
		var wg sync.WaitGroup
		errs := make(chan error, 32)
		for i := range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v6 := i%2 == 1
				a, e := s.Create(fmt.Sprintf("%d-%d.invalid", round, i), v6)
				if e == nil && (!s.Contains(a) || a.Is6() != v6) {
					e = fmt.Errorf("out of range/family: %s", a)
				}
				errs <- e
			}()
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			if e != nil {
				t.Fatal(e)
			}
		}
		gate97Consistent(t, s.storage.(*MemoryStorage))
	}
}

type gate97BlockingStorage struct {
	*MemoryStorage
	entered, release chan struct{}
}

func (s *gate97BlockingStorage) FakeIPStore(a netip.Addr, d string) error {
	close(s.entered)
	<-s.release
	return s.MemoryStorage.FakeIPStore(a, d)
}
func TestGate97FakeIPResetWaitsForStore(t *testing.T) {
	s := gate97Store(t, "198.18.0.0/24", "")
	bs := &gate97BlockingStorage{MemoryStorage: NewMemoryStorage(), entered: make(chan struct{}), release: make(chan struct{})}
	s.storage = bs
	created := make(chan error, 1)
	go func() { _, e := s.Create("pending.invalid", false); created <- e }()
	<-bs.entered
	reset := make(chan error, 1)
	go func() { reset <- s.Reset() }()
	select {
	case <-reset:
		t.Fatal("reset passed pending store")
	case <-time.After(20 * time.Millisecond):
	}
	close(bs.release)
	if e := <-created; e != nil {
		t.Fatal(e)
	}
	if e := <-reset; e != nil {
		t.Fatal(e)
	}
	if _, ok := bs.FakeIPLoadDomain("pending.invalid", false); ok {
		t.Fatal("record resurrected after reset")
	}
	gate97Consistent(t, bs.MemoryStorage)
}
