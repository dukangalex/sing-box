package hysteria

import (
	"context"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"testing"
	"time"
)

func TestGate38OptionsRetainFrameLimit(t *testing.T) {
	st, ct := gateCert(t)
	o := qtls.QUICOptions{IdleTimeout: time.Minute, KeepAlivePeriod: time.Second, StreamReceiveWindow: 100000, ConnectionReceiveWindow: 200000, MaxConcurrentStreams: 10, InitialPacketSize: 1232, DisablePathMTUDiscovery: true}
	svc, e := NewService[int](ServiceOptions{Context: context.Background(), Logger: logger.NOP(), SendBPS: 10000000, ReceiveBPS: 10000000, TLSConfig: st, Handler: gateEcho{}, QUICOptions: o})
	if e != nil {
		t.Fatal(e)
	}
	cli, e := NewClient(ClientOptions{Context: context.Background(), Dialer: N.SystemDialer, Logger: logger.NOP(), SendBPS: 10000000, ReceiveBPS: 10000000, TLSConfig: ct, QUICOptions: o})
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		name    string
		size    int64
		initial uint16
		mtu     bool
	}{{"server", svc.quicConfig.MaxDatagramFrameSize, svc.quicConfig.InitialPacketSize, svc.quicConfig.DisablePathMTUDiscovery}, {"client", cli.quicConfig.MaxDatagramFrameSize, cli.quicConfig.InitialPacketSize, cli.quicConfig.DisablePathMTUDiscovery}} {
		if x.size != 1200 || x.initial != 1232 || !x.mtu {
			t.Fatalf("%s: %+v", x.name, x)
		}
		t.Logf("%s configured frame limit %d, initial packet %d; MTU discovery disabled", x.name, x.size, x.initial)
	}
}
