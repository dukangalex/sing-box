package hysteria2

import (
	"context"
	"github.com/sagernet/sing/common/buf"
	"testing"
)

func TestGate41EmptyDecodedReadPacket(t *testing.T) {
	c := newUDPPacketConn(context.Background(), nil, func() {})
	for _, payload := range [][]byte{[]byte{}, []byte("ok")} {
		original := allocMessage()
		original.fragmentTotal = 1
		original.destination = "127.0.0.1:12345"
		original.data = buf.As(payload)
		packed := original.pack()
		decoded := allocMessage()
		err := decodeUDPMessage(decoded, packed.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		// Decode shares packed bytes, so input/read before releasing packed.
		c.inputPacket(decoded)
		out := buf.NewSize(8)
		_, err = c.ReadPacket(out)
		if len(payload) == 0 {
			if err != nil || out.Len() != 0 {
				t.Fatalf("empty read len=%d err=%v", out.Len(), err)
			}
			t.Log("decoded empty ReadPacket preserved")
		} else if err != nil || string(out.Bytes()) != "ok" {
			t.Fatalf("nonempty %q %v", out.Bytes(), err)
		} else {
			t.Logf("next nonempty read: %q", out.Bytes())
		}
		out.Release()
		packed.Release()
		original.releaseMessage()
	}
}
