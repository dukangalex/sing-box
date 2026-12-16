package route

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"os"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

var gate103Seed, _ = hex.DecodeString("ca0000000108e241a0c601413b4f004046006d8f15dae9999edf39d58df6762822b9a2ab996d7f6a10044338af3b51b1814bc4ac0fa5a87c34c6ae604af8cabc5957c5240174deefc8e378719ffdab2ae4e15bf4514bea4489ad89c322f75f9a383c90d126a0b21104cb519c2bb32e6a134e86896452e942b26c519b8c7ac9e4c99fae5e1f65cf08fb98443b30e4567932e8fb0789820d8f33037b59ac8113530258c9467dfb52489396dae01f099d28b234efa107fa411f2a1ffa2abe74988e03d662d4296024e95ce0fe1671724937157f77b84990478a2d4060676cf0827b4e8c600654111750414dafa0cccb332f3020c2922a015f445df5edc9c7d2d1ceea9fddcc9ff821c9183aa39a70da20fcc057579e1051c1c899148d6cf9d08b4919822082d040d1ce03ca4f216be6cb7ef03db6df0993ef1ccce5c8c648980554f41704526e1809d2545739f5872e75ec797db1c99f5682e2eda9363cb32aa367b7b363c782ddbacf874183cc15c8a2db068dd4093eebdd096ad33832a7939deb0a872279744f5a56dc001ba62fac973bf680f3b362bdd336add4dd102f462b773bf70bfce1921070a802a92025273a177186d1a643081b42175eb789ccddadb71033ef4feacbf6fd282ab622cf61669d73cda559e411c6ccdd8f003443b6933b7729b7a357aa4aa2fba0f365f829a4d497afb5dc2648a53bc9f3e786d955069d0a4781088a5463747dfe9958ea19ea444eae947ec6a67640955f710f93640084f3fbb8ad259b68dbc0ee0b7fab2d81bffd83ed8a6d33522dbfef43bec0a0fb4bdf1cb712dc4ced0680c0687fa240fd157baa232b1c84e14adce6421cf9270f9b3972f98fc67b344b8a4f1fb551e26f7f76d484ed9f8197f231dc5d9a44cc0ddce73d7f810a620851f4e97eb5037ab5135d7c3be5b80cc32d19910b8387aca64c93c02dc3e35238b78e6aff470722078982e58802844932b6041446bfdcc97ba640cbb86721bcd0f40f27b77aa6287ce5674ec1720134b9302875482c3269787e004b9edb483d44f326eef38c0e83cb46af96488c2e696bc2524567fb29c1e8edcd5a73615496d172d46a9d29e0505c0018b7bbb00165eca0389e09c4b1d73b6cc4a2f735a720650134a2e98e8105e20695cf231b92586237dfe0f99c897414e51c21627496276535f07abb53fb2b554376fe520fa45a3e944fd91dfe7a72aead08842b6b63d8edf861fb911954c83bd9a896eb9da4af5eff646455069d747facd4e77c254096843bff7c3e9031dbdf8dc37ea45f1122922fcbc322ec1378f3c7c1af0da62e1052e6210f1b23073f93a82d90e14cb20bc4501d487a1c848674d57a7c269b13590b3a99d8b8b4f6d0dfbd1d2cbbe7a32c0d5c84ae7ec438b0b19f3862d8fabaa828d06c7e3c6967405cd56a1ae90f38633e2ee0e3ecfca3df399fe12f029e0860a1a30da010300d0c94f0bf56091d00011488c1429928b21c739ebf50ba8be91116315d3173f6d2c56735722478c4d74392ba84d1727036b3d64e8c2263b0f33cb8086be587ca6b3940259c06afa2683868856529303ae12e91d7ca874568be7f2bfaa0656dfab0ed31ed90eaea10fb7f3433ec59a334abe6211d547fa0c825ac45d3691e749d15432008de83e9f6d98f368359137ae803d9189b3386f800c7c0cf4b615d1983cf82d9981a8105b60a80fe66c9b0d439b5ba153dd19e9e7483a01cf3b02b4597540b38e658d4eb8455e030b2bf2690bdd78c23f16fe5")

type gate103Conn struct {
	auditPacketConn
	payload []byte
}

func (c *gate103Conn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	c.reads++
	_, err := b.Write(c.payload)
	return M.ParseSocksaddr("127.0.0.1:9999"), err
}
func gate103Sniff(p []byte, multi bool) ([]*N.PacketBuffer, *gate103Conn, *adapter.InboundContext, error) {
	c := &gate103Conn{payload: p}
	m := &adapter.InboundContext{}
	a := &R.RuleActionSniff{Timeout: time.Second}
	if !multi {
		a.PacketSniffers = []sniff.PacketSniffer{sniff.DomainNameQuery}
	}
	r := &Router{logger: logger.NOP()}
	_, out, e := r.actionSniff(context.Background(), m, a, nil, c, nil, nil)
	return out, c, m, e
}
func gate103Release(ps []*N.PacketBuffer) {
	for _, p := range ps {
		p.Buffer.Release()
		N.PutPacketBuffer(p)
	}
}
func TestGate103RetainedCapacity(t *testing.T) {
	for _, n := range []int{0, 1, 1200, 16384, 16385, 32768, 60000, 65535} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			p := bytes.Repeat([]byte{0x7f}, n)
			out, c, m, e := gate103Sniff(p, false)
			defer gate103Release(out)
			if e != nil || len(out) != 1 {
				t.Fatalf("out=%d err=%v", len(out), e)
			}
			if !bytes.Equal(p, out[0].Buffer.Bytes()) {
				t.Fatal("payload changed")
			}
			if n <= buf.UDPBufferSize && out[0].Buffer.Cap() > buf.UDPBufferSize {
				t.Errorf("retained cap=%d for len=%d", out[0].Buffer.Cap(), n)
			}
			if c.reads != 1 || len(c.deadlines) != 2 || !c.deadlines[1].IsZero() || m.SniffContext != nil {
				t.Fatal("limits/state changed")
			}
		})
	}
	out, c, m, e := gate103Sniff(gate103Seed, true)
	defer gate103Release(out)
	if e != nil || len(out) != 16 || c.reads != 16 || m.SniffContext != nil {
		t.Fatalf("multi len=%d reads=%d err=%v", len(out), c.reads, e)
	}
	for _, p := range out {
		if !bytes.Equal(p.Buffer.Bytes(), gate103Seed) {
			t.Fatal("QUIC seed changed")
		}
		if p.Buffer.Cap() > buf.UDPBufferSize {
			t.Errorf("QUIC retained cap=%d", p.Buffer.Cap())
			break
		}
	}
	for i := 0; i < len(c.deadlines); i += 2 {
		if !c.deadlines[i].Equal(c.deadlines[0]) || !c.deadlines[i+1].IsZero() {
			t.Fatal("deadline changed")
		}
	}
}

// Bounded simultaneous retention through actual actionSniff, using a repeated valid QUIC Initial.
// This is a controlled Linux soft-memory-limit experiment, not Android or a hard cgroup limit.
func TestGate103ConcurrentResources(t *testing.T) {
	n := 128
	if v := os.Getenv("GATE103_N"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	if n < 1 || n > 128 {
		t.Fatal("unsafe concurrency")
	}
	runtime.GC()
	var before, held, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	ready := make(chan struct{}, n)
	release := make(chan struct{})
	errors := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ps, c, m, e := gate103Sniff(gate103Seed, true)
			if e != nil || len(ps) != 16 || c.reads != 16 || m.SniffContext != nil {
				errors <- fmt.Errorf("len=%d reads=%d err=%v", len(ps), c.reads, e)
			}
			for _, p := range ps {
				if !bytes.Equal(p.Buffer.Bytes(), gate103Seed) {
					errors <- fmt.Errorf("payload mismatch")
					break
				}
			}
			ready <- struct{}{}
			<-release
			gate103Release(ps)
		}()
	}
	for i := 0; i < n; i++ {
		<-ready
	}
	runtime.GC()
	runtime.ReadMemStats(&held)
	if b, e := os.ReadFile("/proc/self/status"); e == nil {
		t.Log(string(b))
	}
	close(release)
	wg.Wait()
	close(errors)
	for e := range errors {
		t.Error(e)
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("RESOURCE n=%d seed=%d elapsed_ms=%d heap_before=%d heap_held=%d heap_after=%d heap_delta=%d total_alloc_delta=%d gc_delta=%d pause_delta_ns=%d goroutines=%d GOMEMLIMIT=%s", n, len(gate103Seed), time.Since(start).Milliseconds(), before.HeapAlloc, held.HeapAlloc, after.HeapAlloc, int64(held.HeapAlloc)-int64(before.HeapAlloc), after.TotalAlloc-before.TotalAlloc, after.NumGC-before.NumGC, after.PauseTotalNs-before.PauseTotalNs, runtime.NumGoroutine(), os.Getenv("GOMEMLIMIT"))
	runtime.KeepAlive(gate103Seed)
}
