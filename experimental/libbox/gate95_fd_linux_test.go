//go:build linux

package libbox

import (
	"golang.org/x/sys/unix"
	"io"
	"os"
	"testing"
)

func TestGate95JudgeFlowDescriptorTransfer(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	w := &autoRedirectHandlerWrapper{judgeFlowFD: pair[1]}
	a, err := w.JudgeFlowFileDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	b, err := w.JudgeFlowFileDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(int(b))
	if a == b || int(a) == pair[1] || int(b) == pair[1] {
		t.Fatal("getter did not independently duplicate")
	}
	for _, fd := range []int{int(a), int(b)} {
		flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if e != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("CLOEXEC: %d %v", flags, e)
		}
	}
	conn, err := connFromFileDescriptor(int(a), "gate95")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = unix.FcntlInt(uintptr(a), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatalf("transferred original not closed: %v", err)
	}
	if _, err = unix.Write(pair[0], []byte("a")); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 1)
	if _, err = io.ReadFull(conn, data); err != nil || string(data) != "a" {
		t.Fatalf("conn dup: %q %v", data, err)
	}
	if err = conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = unix.Write(pair[0], []byte("b")); err != nil {
		t.Fatal(err)
	}
	if _, err = unix.Read(int(b), data); err != nil || string(data) != "b" {
		t.Fatalf("other owner lost: %q %v", data, err)
	}
	if _, err = unix.FcntlInt(uintptr(pair[1]), unix.F_GETFD, 0); err != nil {
		t.Fatal("source owner closed", err)
	}
}

func TestGate95JudgeFlowDescriptorFailures(t *testing.T) {
	w := &autoRedirectHandlerWrapper{judgeFlowFD: -1}
	if _, err := w.JudgeFlowFileDescriptor(); err == nil {
		t.Fatal("invalid descriptor accepted")
	}
	if _, err := connFromFileDescriptor(-1, "invalid"); err == nil {
		t.Fatal("negative descriptor accepted")
	}
	r, wf, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer wf.Close()
	fd := int(r.Fd())
	// Take a duplicate, since connFromFileDescriptor owns and closes its input.
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if c, err := connFromFileDescriptor(dup, "not-socket"); err == nil {
		c.Close()
		t.Fatal("pipe accepted as net.Conn")
	}
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatalf("failed FileConn leaked input: %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
		t.Fatal("failure closed other owner", err)
	}
}
