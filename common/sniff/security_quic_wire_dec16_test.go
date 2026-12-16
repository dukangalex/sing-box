package sniff

import (
	"context"
	"crypto"
	"crypto/aes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff/internal/qtls"
	"golang.org/x/crypto/hkdf"
)

func wireVarintDec16(x uint64) []byte {
	if x < 64 {
		return []byte{byte(x)}
	}
	if x < 16384 {
		return []byte{byte(x>>8) | 0x40, byte(x)}
	}
	panic("test varint too large")
}

// Construct a protected client QUIC v1 Initial carrying one CRYPTO frame.
// PN is deliberately different from the captured packets. Padding keeps the
// datagram over the QUIC Initial 1200-byte minimum.
func encryptedCryptoDec16(t *testing.T, dcid []byte, pn uint32, offset uint64, payload []byte) []byte {
	t.Helper()
	frame := []byte{0x06}
	frame = append(frame, wireVarintDec16(offset)...)
	frame = append(frame, wireVarintDec16(uint64(len(payload)))...)
	frame = append(frame, payload...)
	if len(frame) > 1400 {
		t.Fatal("fragment too large for test")
	}
	for len(frame) < 1200 {
		frame = append(frame, 0)
	}
	header := []byte{0xc3, 0, 0, 0, 1, byte(len(dcid))}
	header = append(header, dcid...)
	header = append(header, 0, 0) // source connection ID and token length
	header = append(header, wireVarintDec16(uint64(4+len(frame)+16))...)
	pnOffset := len(header)
	header = binary.BigEndian.AppendUint32(header, pn)
	initial := hkdf.Extract(crypto.SHA256.New, dcid, qtls.SaltV1)
	secret := qtls.HKDFExpandLabel(crypto.SHA256, initial, nil, "client in", 32)
	key := qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, qtls.HKDFLabelKeyV1, 16)
	iv := qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, qtls.HKDFLabelIVV1, 12)
	hp := qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, qtls.HKDFLabelHeaderProtectionV1, 16)
	cipher := qtls.AEADAESGCMTLS13(key, iv)
	nonce := make([]byte, 8)
	binary.BigEndian.PutUint64(nonce, uint64(pn))
	packet := cipher.Seal(append([]byte(nil), header...), nonce, frame, header)
	block, err := aes.NewCipher(hp)
	if err != nil {
		t.Fatal(err)
	}
	var mask [16]byte
	block.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		packet[pnOffset+i] ^= mask[i+1]
	}
	return packet
}

func TestSecurityEncryptedQUICOverlapDec16(t *testing.T) {
	var captured [][]byte
	for _, s := range securityFragmentsDec16 {
		p, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		captured = append(captured, p)
	}
	dcidLen := int(captured[0][5])
	dcid := captured[0][6 : 6+dcidLen]
	// This observation only supplies captured ClientHello bytes for constructing
	// the encrypted test packets. Each asserted path starts with fresh metadata and
	// feeds packets exclusively through QUICClientHello; no fragment injection.
	var probe adapter.InboundContext
	if e := QUICClientHello(context.Background(), &probe, captured[0]); !errors.Is(e, ErrNeedMoreData) {
		t.Fatalf("probe: %v", e)
	}
	fragments := probe.SniffContext.([]qCryptoFragment)
	if len(fragments) == 0 || len(fragments[0].payload) < 10 {
		t.Fatal("captured fragment unavailable")
	}
	fragment := fragments[0]
	t.Run("tampered-authentication-tag", func(t *testing.T) {
		packet := encryptedCryptoDec16(t, dcid, 0x74123457, fragment.offset, fragment.payload)
		packet[len(packet)-1] ^= 1
		var m adapter.InboundContext
		if e := QUICClientHello(context.Background(), &m, packet); e == nil || errors.Is(e, ErrNeedMoreData) {
			t.Fatalf("tampered ciphertext accepted: %v", e)
		}
	})
	for _, tc := range []struct {
		name     string
		shift    int
		conflict bool
	}{
		{"identical", 0, false}, {"same-offset-conflict", 0, true}, {"partial-identical", 2, false}, {"partial-conflict", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := append([]byte(nil), fragment.payload[tc.shift:]...)
			if tc.conflict {
				data[len(data)/2] ^= 0xff
			}
			packet := encryptedCryptoDec16(t, dcid, 0x74123456, fragment.offset+uint64(tc.shift), data)
			var m adapter.InboundContext
			if e := QUICClientHello(context.Background(), &m, captured[0]); !errors.Is(e, ErrNeedMoreData) {
				t.Fatalf("first: %v", e)
			}
			err := QUICClientHello(context.Background(), &m, packet)
			if tc.conflict {
				if err == nil || !strings.Contains(err.Error(), "conflicting QUIC crypto fragments") || m.Domain != "" {
					t.Fatalf("encrypted conflict accepted: %v %q", err, m.Domain)
				}
				return
			}
			if err != nil && !errors.Is(err, ErrNeedMoreData) {
				t.Fatalf("encrypted retransmission: %v", err)
			}
			for _, p := range captured[1:] {
				err = QUICClientHello(context.Background(), &m, p)
				if err != nil && !errors.Is(err, ErrNeedMoreData) {
					break
				}
			}
			if err != nil || m.Domain != "www.google.com" {
				t.Fatalf("valid retransmission: %v %q", err, m.Domain)
			}
		})
	}
}
