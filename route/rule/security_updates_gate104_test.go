package rule

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/stretchr/testify/require"
)

// In-memory cache isolates fetch transaction behavior, not disk durability.
type gate104Cache struct {
	adapter.CacheFile
	value *adapter.SavedBinary
	saves int
}

func (c *gate104Cache) LoadRuleSet(string) *adapter.SavedBinary { return c.value }
func (c *gate104Cache) SaveRuleSet(_ string, v *adapter.SavedBinary) error {
	c.value = v
	c.saves++
	return nil
}

type gate104Transport struct{ *http.Transport }

func (t gate104Transport) Reset() { t.CloseIdleConnections() }

type gate104Manager struct{ transport adapter.HTTPTransport }

func (m gate104Manager) DefaultTransport() adapter.HTTPTransport { return m.transport }
func (m gate104Manager) ResolveTransport(context.Context, logger.ContextLogger, option.HTTPClientOptions) (adapter.HTTPTransport, error) {
	return m.transport, nil
}
func (m gate104Manager) ResetNetwork() { m.transport.Reset() }
func gate104Context(t *testing.T) context.Context {
	return filemanager.WithDefault(context.Background(), "", t.TempDir(), os.Getuid(), os.Getgid())
}

func TestGate104RemoteFetchTransaction(t *testing.T) {
	ctx := gate104Context(t)
	ctx = service.ContextWith[adapter.DNSRuleSetUpdateValidator](ctx, &fakeDNSRuleSetUpdateValidator{validate: func(_ string, m adapter.RuleSetMetadata) error {
		if m.ContainsDNSQueryTypeRule {
			return fmt.Errorf("conflicting DNS mode")
		}
		return nil
	}})
	var body atomic.Value
	body.Store(`{"version":4,"rules":[{"domain":["old.example"]}]}`)
	var status atomic.Int32
	status.Store(200)
	var seen atomic.Value
	seen.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get("If-None-Match"))
		w.Header().Set("ETag", `"test-v1"`)
		w.WriteHeader(int(status.Load()))
		fmt.Fprint(w, body.Load().(string))
	}))
	defer srv.Close()
	s, err := NewRemoteRuleSet(ctx, logger.NOP(), "test", option.RuleSet{Format: C.RuleSetFormatSource})
	require.NoError(t, err)
	defer s.Close()
	s.url = srv.URL
	s.urlHash = sha256.Sum256([]byte(s.url))
	s.httpClient = srv.Client()
	c := &gate104Cache{}
	s.cacheFile = c
	var callbacks atomic.Int32
	s.RegisterCallback(func(adapter.RuleSet) { callbacks.Add(1) })
	require.NoError(t, s.fetch(ctx, true))
	old := s.content.Load()
	saved := c.value
	updated := s.lastUpdated
	require.True(t, s.Match(&adapter.InboundContext{Domain: "old.example"}))
	require.Equal(t, int32(1), callbacks.Load())
	require.Equal(t, 1, c.saves)
	for _, bad := range []string{`{`, `{"version":4,"rules":[{"query_type":["A"]}]}`, `{"version":4,"rules":[{"ip_cidr":["not-a-prefix"]}]}`} {
		body.Store(bad)
		require.Error(t, s.fetch(ctx, false))
		require.Same(t, old, s.content.Load())
		require.Same(t, saved, c.value)
		require.Equal(t, updated, s.lastUpdated)
		require.Equal(t, int32(1), callbacks.Load())
		require.Equal(t, 1, c.saves)
	}
	status.Store(500)
	require.Error(t, s.fetch(ctx, false))
	require.Same(t, old, s.content.Load())
	status.Store(304)
	require.NoError(t, s.fetch(ctx, false))
	require.Equal(t, `"test-v1"`, seen.Load())
	require.Same(t, old, s.content.Load())
	require.Equal(t, int32(1), callbacks.Load())
	require.Equal(t, 2, c.saves)
	status.Store(200)
	body.Store(`{"version":4,"rules":[{"domain":["new.example"]}]}`)
	require.NoError(t, s.fetch(ctx, false))
	require.NotSame(t, old, s.content.Load())
	require.True(t, s.Match(&adapter.InboundContext{Domain: "new.example"}))
	require.False(t, s.Match(&adapter.InboundContext{Domain: "old.example"}))
	require.Equal(t, int32(2), callbacks.Load())
}

func TestGate104CacheURLBinding(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(fmt.Sprint(same), func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				fmt.Fprint(w, `{"version":4,"rules":[{"domain":["network.example"]}]}`)
			}))
			defer srv.Close()
			tr := gate104Transport{http.DefaultTransport.(*http.Transport).Clone()}
			defer tr.CloseIdleConnections()
			hash := sha256.Sum256([]byte(srv.URL))
			if !same {
				hash = sha256.Sum256([]byte("https://old.invalid/test"))
			}
			c := &gate104Cache{value: &adapter.SavedBinary{Content: []byte(`{"version":4,"rules":[{"domain":["cache.example"]}]}`), LastUpdated: time.Now(), URLHash: hash[:]}}
			ctx := service.ContextWith[adapter.CacheFile](gate104Context(t), c)
			ctx = service.ContextWith[adapter.HTTPClientManager](ctx, gate104Manager{tr})
			s, err := NewRemoteRuleSet(ctx, logger.NOP(), "test", option.RuleSet{Format: C.RuleSetFormatSource})
			require.NoError(t, err)
			defer s.Close()
			s.url = srv.URL
			s.urlHash = sha256.Sum256([]byte(s.url))
			start := adapter.NewHTTPStartContext()
			defer start.Close()
			require.NoError(t, s.StartContext(ctx, start))
			require.Equal(t, same, s.Match(&adapter.InboundContext{Domain: "cache.example"}))
			require.Equal(t, !same, s.Match(&adapter.InboundContext{Domain: "network.example"}))
			if same {
				require.Zero(t, requests.Load())
			} else {
				require.Equal(t, int32(1), requests.Load())
			}
		})
	}
}

func TestGate104SnapshotConcurrent(t *testing.T) {
	s, err := NewRemoteRuleSet(gate104Context(t), logger.NOP(), "test", option.RuleSet{Format: C.RuleSetFormatSource})
	require.NoError(t, err)
	defer s.Close()
	a := []byte(`{"version":4,"rules":[{"domain":["a.example"]}]}`)
	b := []byte(`{"version":4,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}`)
	require.NoError(t, s.loadBytes(a))
	var wg sync.WaitGroup
	for j := 0; j < 8; j++ {
		wg.Go(func() {
			for i := 0; i < 300; i++ {
				v := s.loadContent()
				if v.metadata.ContainsIPCIDRRule {
					require.False(t, v.Match(&adapter.InboundContext{Domain: "a.example"}))
				} else {
					require.True(t, v.Match(&adapter.InboundContext{Domain: "a.example"}))
				}
				_ = s.Metadata()
				_ = s.String()
				_ = s.ExtractIPSet()
			}
		})
	}
	for i := 0; i < 200; i++ {
		require.NoError(t, s.loadBytes(b))
		require.NoError(t, s.loadBytes(a))
	}
	wg.Wait()
}

func TestGate104SharedFileWatcher(t *testing.T) {
	ctx := gate104Context(t)
	path := filepath.Join(t.TempDir(), "rules.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"version":4,"rules":[{"domain":["old.example"]}]}`), 0600))
	var sets []adapter.RuleSet
	events := make(chan string, 64)
	for _, tag := range []string{"first", "second"} {
		s, err := NewLocalRuleSet(ctx, logger.NOP(), tag, option.RuleSet{Type: C.RuleSetTypeLocal, Format: C.RuleSetFormatSource, LocalOptions: option.LocalRuleSet{Path: path}})
		require.NoError(t, err)
		s.IncRef()
		s.RegisterCallback(func(s adapter.RuleSet) { events <- s.Name() })
		sets = append(sets, s)
		defer s.Close()
	}
	u := NewRuleSetUpdater(ctx, logger.NOP(), sets)
	require.NotNil(t, u)
	u.Start()
	defer u.Close()
	require.NotNil(t, u.watcher)
	require.NoError(t, os.WriteFile(path, []byte(`{"version":4,"rules":[{"domain":["new.example"]}]}`), 0600))
	seen := map[string]bool{}
	timeout := time.After(3 * time.Second)
	for len(seen) < 2 {
		select {
		case tag := <-events:
			seen[tag] = true
		case <-timeout:
			t.Fatal("shared path did not update both referenced sets")
		}
	}
	for _, s := range sets {
		require.True(t, s.Match(&adapter.InboundContext{Domain: "new.example"}))
		require.False(t, s.Match(&adapter.InboundContext{Domain: "old.example"}))
	}
}
