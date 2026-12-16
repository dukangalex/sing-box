package sniff

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/sagernet/sing-box/adapter"
	"testing"
)

// Insert a conflicting CRYPTO overlap into the saved, decrypted fragments from
// a real QUIC Initial; subsequent packets still go through the actual parser.
func TestAuditConflictingCryptoOverlapDec16(t *testing.T) {
	var packets [][]byte
	for _, s := range securityFragmentsDec16 {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		packets = append(packets, b)
	}
	for _, tc := range []struct {
		name    string
		shift   int
		corrupt bool
	}{
		{"identical", 0, false}, {"same-offset-conflict", 0, true}, {"partial-identical", 2, false}, {"partial-conflict", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m adapter.InboundContext
			e := QUICClientHello(context.Background(), &m, packets[0])
			if !errors.Is(e, ErrNeedMoreData) {
				t.Fatalf("first packet: %v", e)
			}
			fragments, ok := m.SniffContext.([]qCryptoFragment)
			if !ok || len(fragments) == 0 || len(fragments[0].payload) < 6 {
				t.Fatal("no usable stored fragment")
			}
			f := fragments[0]
			altered := append([]byte(nil), f.payload[tc.shift:]...)
			if tc.corrupt {
				altered[len(altered)/2] ^= 0xff
			}
			m.SniffContext = append(fragments, qCryptoFragment{offset: f.offset + uint64(tc.shift), length: uint64(len(altered)), payload: altered})
			for _, p := range packets[1:] {
				e = QUICClientHello(context.Background(), &m, p)
				if e != nil && !errors.Is(e, ErrNeedMoreData) {
					break
				}
			}
			if tc.corrupt {
				if e == nil || errors.Is(e, ErrNeedMoreData) {
					t.Fatalf("conflict accepted: %v %q", e, m.Domain)
				}
				if m.Domain != "" {
					t.Fatalf("domain set on conflict: %q", m.Domain)
				}
			} else if e != nil || m.Domain != "www.google.com" {
				t.Fatalf("valid retransmission err=%v domain=%q", e, m.Domain)
			}
		})
	}
}
