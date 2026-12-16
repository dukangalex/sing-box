//go:build linux

package libbox

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type gate98v6Handler struct {
	*autoRedirectServiceHandler
	action tun.FlowAction
	failed bool
	judges atomic.Int32
	tcp    atomic.Int32
}

func (h *gate98v6Handler) JudgeFlow(n uint8, s, d netip.AddrPort, b []byte) tun.FlowVerdict {
	h.judges.Add(1)
	if h.failed {
		return h.autoRedirectServiceHandler.JudgeFlow(n, s, d, b)
	}
	return tun.FlowVerdict{Action: h.action}
}
func (h *gate98v6Handler) NewConnectionEx(ctx context.Context, c net.Conn, s, d M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.tcp.Add(1)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	b := make([]byte, 100)
	n, e := c.Read(b)
	if e == nil {
		_, _ = c.Write(append([]byte("redirect:"), b[:n]...))
	}
}
func TestGate98IPv6Rules(t *testing.T) {
	if os.Getenv("GATE98_NETNS") != "1" {
		t.Skip("private netns runner only")
	}
	seq := 0
	for _, iptables := range []bool{false} {
		for _, mode := range []string{"failure", "bypass", "reject", "flow"} {
			for _, proto := range []string{"tcp", "udp"} {
				port := 18000 + seq
				seq++
				t.Run(fmt.Sprintf("iptables=%v/%s/%s", iptables, mode, proto), func(t *testing.T) {
					a, b := net.Pipe()
					c := newJudgeFlowClient(a)
					_ = c.Close()
					_ = b.Close()
					h := &gate98v6Handler{autoRedirectServiceHandler: &autoRedirectServiceHandler{judgeClient: c, logger: logger.NOP()}, failed: mode == "failure", action: tun.ActionFlow}
					if mode == "bypass" {
						h.action = tun.ActionBypass
					}
					if mode == "reject" {
						h.action = tun.ActionReject
					}
					finder := control.NewDefaultInterfaceFinder()
					if e := finder.Update(); e != nil {
						t.Fatal(e)
					}
					nm, e := tun.NewNetworkUpdateMonitor(logger.NOP())
					if e != nil {
						t.Fatal(e)
					}
					if e = nm.Start(); e != nil {
						t.Fatal(e)
					}
					defer nm.Close()
					dm, e := tun.NewDefaultInterfaceMonitor(nm, logger.NOP(), tun.DefaultInterfaceMonitorOptions{InterfaceFinder: finder})
					if e != nil {
						t.Fatal(e)
					}
					if e = dm.Start(); e != nil {
						t.Fatal(e)
					}
					defer dm.Close()
					opts := tun.Options{Name: "g98tun", Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")}, Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:98::1/126")}, MTU: 1500, AutoRoute: true, AutoRedirectMarkMode: true, IPRoute2TableIndex: 2022, IPRoute2RuleIndex: 9000, IPRoute2AutoRedirectFallbackRuleIndex: 32768, InterfaceFinder: finder, InterfaceMonitor: dm, Logger: logger.NOP(), DNSMode: tun.DNSModeDisabled}
					dev, e := tun.New(opts)
					if e != nil {
						t.Fatal(e)
					}
					defer dev.Close()
					if e = dev.Start(); e != nil {
						t.Fatal(e)
					}
					var packets atomic.Int32
					done := make(chan struct{})
					go func() {
						defer close(done)
						p := make([]byte, 65536)
						for {
							n, e := dev.Read(p)
							if e != nil {
								return
							}
							if n >= 48 && p[0]>>4 == 6 && p[6] == 17 && int(p[42])<<8|int(p[43]) == port {
								packets.Add(1)
							}
						}
					}()
					r, e := tun.NewAutoRedirect(tun.AutoRedirectOptions{Context: context.Background(), TunOptions: &opts, Handler: h, Logger: logger.NOP(), InterfaceFinder: finder, NetworkMonitor: nm, TableName: "gate98", DisableNFTables: iptables})
					if e != nil {
						t.Fatal(e)
					}
					if e = r.Start(); e != nil {
						t.Fatal(e)
					}
					defer r.Close()
					defer func() {
						rules, _ := exec.Command("sh", "-c", "nft list ruleset; iptables-save; ip -6 rule; ip -6 route show table all").CombinedOutput()
						_ = os.WriteFile(fmt.Sprintf("/home/user/workspace/gate98-ipv6-evidence/cleanup-rules-%02d.log", port-18000), rules, 0644)
					}()
					out, e := exec.Command("ip", "netns", "exec", "g98src", "python3", "/home/user/workspace/gate98-ipv6-evidence/endpoint.py", proto, fmt.Sprint(port)).CombinedOutput()
					if e != nil {
						t.Fatalf("client %v %s", e, out)
					}
					result := strings.TrimSpace(string(out))
					origin, err := os.ReadFile("/home/user/workspace/gate98-ipv6-evidence/origin.log")
					if err != nil {
						t.Fatal(err)
					}
					originHit := strings.Contains(string(origin), fmt.Sprintf("\"port\": %d,", port))
					if originHit != (mode == "bypass") {
						t.Fatalf("origin reached=%v mode=%s", originHit, mode)
					}
					j, tc, pc := h.judges.Load(), h.tcp.Load(), packets.Load()
					t.Logf("result=%q judges=%d tcpRedirect=%d tunUDP=%d", result, j, tc, pc)
					if j == 0 {
						t.Fatal("not judged")
					}
					if mode == "bypass" {
						if result != "origin:gate98" || tc != 0 || pc != 0 {
							t.Fatal("bypass not origin")
						}
					} else if mode == "reject" {
						if strings.Contains(result, "gate98") || tc != 0 || (proto == "tcp" && pc != 0) || (proto == "udp" && pc < 1) {
							t.Fatal("reject reached handler/origin")
						}
					} else if proto == "tcp" && mode == "failure" {
						if result != "redirect:gate98" || tc != 1 {
							t.Fatal("failure TCP not redirect")
						}
					} else if proto == "tcp" && mode == "flow" {
						if !strings.HasPrefix(result, "blocked:") || tc != 0 {
							t.Fatal("Flow TCP unexpected handler or response")
						}
					} else if proto == "udp" {
						if !strings.HasPrefix(result, "blocked:") || pc < 1 {
							t.Fatal("UDP not delivered to unconsumed TUN")
						}
					}
					rules, _ := exec.Command("sh", "-c", "nft list ruleset; iptables-save; ip -6 rule; ip -6 route show table all").CombinedOutput()
					_ = os.WriteFile(fmt.Sprintf("/home/user/workspace/gate98-ipv6-evidence/rules-%02d.log", port-18000), rules, 0644)
					_ = dev.Close()
					select {
					case <-done:
					case <-time.After(time.Second):
						t.Error("TUN reader stuck")
					}
				})
			}
		}
	}
}
