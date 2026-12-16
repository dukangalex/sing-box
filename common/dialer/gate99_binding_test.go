package dialer

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

type g99Monitor struct {
	tun.DefaultInterfaceMonitor
	def  *control.Interface
	mine []string
}

func (m *g99Monitor) DefaultInterface() *control.Interface { return m.def }
func (m *g99Monitor) MyInterfaces() []string               { return m.mine }

type g99Network struct {
	adapter.NetworkManager
	interfaces []adapter.NetworkInterface
	mon        *g99Monitor
}

func (n *g99Network) NetworkInterfaces() []adapter.NetworkInterface { return n.interfaces }
func (n *g99Network) InterfaceMonitor() tun.DefaultInterfaceMonitor { return n.mon }
func TestGate99SelectInterfaces(t *testing.T) {
	wifi := iface("wlan-test", 21)
	wifi.Type = C.InterfaceTypeWIFI
	cell := iface("cell-test", 22)
	cell.Type = C.InterfaceTypeCellular
	own := iface("tun-test", 90)
	n := &g99Network{interfaces: []adapter.NetworkInterface{wifi, cell, own}, mon: &g99Monitor{def: &control.Interface{Index: 21}, mine: []string{"tun-test"}}}
	cases := []struct {
		name         string
		strategy     C.NetworkStrategy
		def          int
		types        []C.InterfaceType
		wantP, wantF []int
	}{
		{"current-default", C.NetworkStrategyDefault, 21, nil, []int{21}, nil},
		{"stale-default", C.NetworkStrategyDefault, 9, nil, []int{21, 22}, nil},
		{"excluded-own-default", C.NetworkStrategyDefault, 90, nil, []int{21, 22}, nil},
		{"current-fallback", C.NetworkStrategyFallback, 21, nil, []int{21}, []int{22}},
		{"stale-fallback", C.NetworkStrategyFallback, 9, nil, []int{21, 22}, nil},
		{"hybrid", C.NetworkStrategyHybrid, 21, nil, []int{21, 22}, nil},
		{"explicit-cellular", C.NetworkStrategyDefault, 21, []C.InterfaceType{C.InterfaceTypeCellular}, []int{22}, nil},
	}
	ids := func(v []adapter.NetworkInterface) []int {
		var a []int
		for _, i := range v {
			a = append(a, i.Index)
		}
		return a
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n.mon.def.Index = c.def
			p, f := selectInterfaces(n, c.strategy, c.types, nil)
			if !reflect.DeepEqual(ids(p), c.wantP) || !reflect.DeepEqual(ids(f), c.wantF) {
				t.Fatalf("p=%v f=%v", ids(p), ids(f))
			}
		})
	}
	n.interfaces = nil
	p, f := selectInterfaces(n, C.NetworkStrategyDefault, nil, nil)
	if len(p)+len(f) != 0 {
		t.Fatal("empty list fabricated interface")
	}
}
func TestGate99ExplicitBindConstruction(t *testing.T) {
	a4 := badoption.Addr(netip.MustParseAddr("127.0.0.2"))
	a6 := badoption.Addr(netip.MustParseAddr("::1"))
	d, err := NewDefault(context.Background(), option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{Inet4BindAddress: &a4, Inet6BindAddress: &a6, UDPBindPort: 32123}})
	if err != nil {
		t.Fatal(err)
	}
	if !d.dialer4.LocalAddr.(*net.TCPAddr).IP.Equal(net.ParseIP("127.0.0.2")) || !d.dialer6.LocalAddr.(*net.TCPAddr).IP.Equal(net.ParseIP("::1")) {
		t.Fatal("TCP bind lost")
	}
	if d.udpDialer4.LocalAddr.(*net.UDPAddr).Port != 32123 || d.udpDialer6.LocalAddr.(*net.UDPAddr).Port != 32123 || d.udpAddr4 != "127.0.0.2:32123" || d.udpAddr6 != "[::1]:32123" {
		t.Fatal("UDP bind lost")
	}
	strategy := option.NetworkStrategy(C.NetworkStrategyHybrid)
	for _, o := range []option.AbstractDialerOptions{{Inet4BindAddress: &a4, NetworkStrategy: &strategy}, {Inet6BindAddress: &a6, NetworkStrategy: &strategy}, {BindInterface: "lo", NetworkStrategy: &strategy}} {
		if _, err := NewDefault(context.Background(), option.DialerOptions{AbstractDialerOptions: o}); err == nil {
			t.Fatal("explicit bind plus strategy accepted")
		}
	}
}

func TestGate99BoundLoopbackSockets(t *testing.T) {
	for _, family := range []string{"4", "6"} {
		t.Run(family, func(t *testing.T) {
			local, target := "127.0.0.2", "127.0.0.1"
			if family == "6" {
				local, target = "::1", "::1"
			}
			addr := badoption.Addr(netip.MustParseAddr(local))
			o := option.DialerOptions{}
			if family == "4" {
				o.Inet4BindAddress = &addr
			} else {
				o.Inet6BindAddress = &addr
			}
			d, err := NewDefault(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp"+family, net.JoinHostPort(target, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			dest := M.ParseSocksaddr(ln.Addr().String())
			conn, err := d.DialContext(ctx, "tcp"+family, dest)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			if !server.RemoteAddr().(*net.TCPAddr).IP.Equal(net.ParseIP(local)) {
				t.Fatalf("TCP source=%v", server.RemoteAddr())
			}
			origin, err := net.ListenPacket("udp"+family, net.JoinHostPort(target, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			origin.SetDeadline(time.Now().Add(time.Second))
			dest = M.ParseSocksaddr(origin.LocalAddr().String())
			pc, err := d.ListenPacket(ctx, dest)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			pc.SetDeadline(time.Now().Add(time.Second))
			if _, err = pc.WriteTo([]byte("probe"), origin.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 16)
			n, from, err := origin.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			if string(buf[:n]) != "probe" || !from.(*net.UDPAddr).IP.Equal(net.ParseIP(local)) {
				t.Fatalf("UDP n=%d source=%v", n, from)
			}
			if _, err = origin.WriteTo([]byte("reply"), from); err != nil {
				t.Fatal(err)
			}
			n, _, err = pc.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "reply" {
				t.Fatalf("UDP reply n=%d err=%v", n, err)
			}
		})
	}
}

type g99ConstructorNetwork struct {
	adapter.NetworkManager
	auto      bool
	defaults  adapter.NetworkOptions
	autoCalls int
}

func (n *g99ConstructorNetwork) InterfaceFinder() control.InterfaceFinder {
	return control.NewDefaultInterfaceFinder()
}
func (n *g99ConstructorNetwork) DefaultOptions() adapter.NetworkOptions   { return n.defaults }
func (n *g99ConstructorNetwork) AutoDetectInterface() bool                { return n.auto }
func (n *g99ConstructorNetwork) AutoDetectInterfaceFunc() control.Func    { n.autoCalls++; return nil }
func (n *g99ConstructorNetwork) AutoRedirectOutputMarkFunc() control.Func { return nil }
func TestGate99DefaultBindSelection(t *testing.T) {
	for _, c := range []struct {
		name     string
		auto     bool
		explicit string
		source   bool
		netns    string
		wantBind string
		wantAuto int
	}{
		{name: "configured-default", wantBind: "default-fixture"},
		{name: "auto-precedes-default", auto: true, wantAuto: 1},
		{name: "explicit-interface-suppresses-default", auto: true, explicit: "lo", wantBind: "lo"},
		{name: "explicit-address-suppresses-default", auto: true, source: true},
		{name: "netns-suppresses-host-default", auto: true, netns: "fixture-only-not-entered"},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := &g99ConstructorNetwork{auto: c.auto, defaults: adapter.NetworkOptions{BindInterface: "default-fixture"}}
			ctx := service.ContextWith[adapter.NetworkManager](context.Background(), n)
			o := option.DialerOptions{}
			o.BindInterface = c.explicit
			o.NetNs = c.netns
			if c.source {
				a := badoption.Addr(netip.MustParseAddr("127.0.0.2"))
				o.Inet4BindAddress = &a
			}
			d, err := NewDefault(ctx, o)
			if err != nil {
				t.Fatal(err)
			}
			if d.bindInterface != c.wantBind || n.autoCalls != c.wantAuto {
				t.Fatalf("bind=%q autoCalls=%d", d.bindInterface, n.autoCalls)
			}
		})
	}
}
