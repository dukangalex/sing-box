//go:build linux

package libbox

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
)

var gate96Source = netip.MustParseAddrPort("192.0.2.10:12345")
var gate96Destination = netip.MustParseAddrPort("198.51.100.20:443")

func gate96Await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("judge fixture did not finish")
		var z T
		return z
	}
}

// Drives the actual client and production service adapter, not a substitute JudgeFlow.
func TestGate96JudgeErrorFallback(t *testing.T) {
	for _, protocol := range []uint8{6, 17, 1, 58} {
		for _, failure := range []string{"closed-client", "request-write", "response-eof", "response-truncated"} {
			t.Run(string(rune(protocol))+"/"+failure, func(t *testing.T) {
				a, b := net.Pipe()
				c := newJudgeFlowClient(a)
				defer c.Close()
				defer b.Close()
				ready := make(chan struct{})
				switch failure {
				case "closed-client":
					c.Close()
					close(ready)
				case "request-write":
					b.Close()
					close(ready)
				default:
					go func() {
						defer close(ready)
						var h [judgeFlowRequestHeaderSize]byte
						if _, e := io.ReadFull(b, h[:]); e != nil {
							return
						}
						if failure == "response-truncated" {
							_, _ = b.Write(h[:4])
						}
						_ = b.Close()
					}()
				}
				h := &autoRedirectServiceHandler{judgeClient: c, logger: logger.NOP()}
				result := make(chan tun.FlowVerdict, 1)
				go func() { result <- h.JudgeFlow(protocol, gate96Source, gate96Destination, nil) }()
				verdict := gate96Await(t, result)
				gate96Await(t, ready)
				if verdict.Action != tun.ActionAccept {
					t.Fatalf("existing fallback changed: %v", verdict.Action)
				}
				c.pendingAccess.Lock()
				n, closed := len(c.pending), c.closed
				c.pendingAccess.Unlock()
				if n != 0 || !closed {
					t.Fatalf("not drained: %d %v", n, closed)
				}
			})
		}
	}
}

type gate96Handler struct {
	tun.AutoRedirectHandler
	action tun.FlowAction
}

func (h gate96Handler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) tun.FlowVerdict {
	return tun.FlowVerdict{Action: h.action}
}

func TestGate96JudgeSuccessfulActionsUnchanged(t *testing.T) {
	for _, action := range []tun.FlowAction{tun.ActionAccept, tun.ActionFlow, tun.ActionReject, tun.ActionDrop, tun.ActionBypass, tun.ActionHijackDNS} {
		a, b := net.Pipe()
		c := newJudgeFlowClient(a)
		s := newJudgeFlowServer(b, gate96Handler{action: action})
		h := &autoRedirectServiceHandler{judgeClient: c, logger: logger.NOP()}
		result := make(chan tun.FlowVerdict, 1)
		go func() { result <- h.JudgeFlow(6, gate96Source, gate96Destination, []byte("synthetic")) }()
		got := gate96Await(t, result)
		c.Close()
		s.Close()
		if got.Action != action {
			t.Fatalf("action %d became %d", action, got.Action)
		}
	}
}

func TestGate96JudgePeerDeathDrainsConcurrentRequests(t *testing.T) {
	a, b := net.Pipe()
	c := newJudgeFlowClient(a)
	defer c.Close()
	defer b.Close()
	const n = 12
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for i := 0; i < n; i++ {
			var h [judgeFlowRequestHeaderSize]byte
			if _, e := io.ReadFull(b, h[:]); e != nil {
				return
			}
		}
		b.Close()
	}()
	var wg sync.WaitGroup
	results := make(chan tun.FlowAction, n)
	errors := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := c.JudgeFlow(17, gate96Source, gate96Destination, nil)
			results <- v
			errors <- e
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	gate96Await(t, done)
	gate96Await(t, readDone)
	for i := 0; i < n; i++ {
		if e := <-errors; e == nil {
			t.Fatal("peer death lost error")
		}
		if v := <-results; v != 0 {
			t.Fatalf("unexpected action %d", v)
		}
	}
	c.pendingAccess.Lock()
	defer c.pendingAccess.Unlock()
	if len(c.pending) != 0 || !c.closed {
		t.Fatal("pending leak")
	}
}

func TestGate96JudgeLiveSilentPeerWaitsUntilClose(t *testing.T) {
	a, b := net.Pipe()
	c := newJudgeFlowClient(a)
	defer c.Close()
	defer b.Close()
	got := make(chan error, 1)
	go func() { _, e := c.JudgeFlow(6, gate96Source, gate96Destination, nil); got <- e }()
	var header [judgeFlowRequestHeaderSize]byte
	if _, e := io.ReadFull(b, header[:]); e != nil {
		t.Fatal(e)
	}
	c.pendingAccess.Lock()
	n, closed := len(c.pending), c.closed
	c.pendingAccess.Unlock()
	if n != 1 || closed {
		t.Fatal("not waiting for live peer")
	}
	select {
	case <-got:
		t.Fatal("silent peer unexpectedly produced verdict")
	default:
	}
	c.Close()
	if e := gate96Await(t, got); e == nil {
		t.Fatal("close did not propagate")
	}
}

func TestGate96JudgeResponseIDMismatchRemainsPending(t *testing.T) {
	a, b := net.Pipe()
	c := newJudgeFlowClient(a)
	defer c.Close()
	defer b.Close()
	got := make(chan error, 1)
	go func() { _, e := c.JudgeFlow(6, gate96Source, gate96Destination, nil); got <- e }()
	var header [judgeFlowRequestHeaderSize]byte
	if _, e := io.ReadFull(b, header[:]); e != nil {
		t.Fatal(e)
	}
	var response [judgeFlowResponseSize]byte
	binary.BigEndian.PutUint64(response[:8], binary.BigEndian.Uint64(header[:8])+100)
	response[8] = byte(tun.ActionBypass)
	if _, e := b.Write(response[:]); e != nil {
		t.Fatal(e)
	}
	c.pendingAccess.Lock()
	n := len(c.pending)
	c.pendingAccess.Unlock()
	if n != 1 {
		t.Fatal("mismatched ID consumed request")
	}
	c.Close()
	if e := gate96Await(t, got); e == nil {
		t.Fatal("close did not propagate")
	}
}
