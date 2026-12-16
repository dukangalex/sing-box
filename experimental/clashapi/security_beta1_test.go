package clashapi

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func makeSecurityArchive(t *testing.T, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range names {
		f, e := w.Create(name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write([]byte("content")); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
func TestExternalUISecurityBeta1(t *testing.T) {
	t.Run("root files", func(t *testing.T) {
		dir := t.TempDir()
		s := &Server{ctx: context.Background()}
		if e := s.downloadZIP(bytes.NewReader(makeSecurityArchive(t, "index.html")), dir); e != nil {
			t.Fatal(e)
		}
		if _, e := os.Stat(filepath.Join(dir, "index.html")); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("single directory", func(t *testing.T) {
		dir := t.TempDir()
		s := &Server{ctx: context.Background()}
		if e := s.downloadZIP(bytes.NewReader(makeSecurityArchive(t, "ui/index.html", "ui/css/site.css")), dir); e != nil {
			t.Fatal(e)
		}
		if _, e := os.Stat(filepath.Join(dir, "css/site.css")); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("traversal rejected", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "ui")
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		s := &Server{ctx: context.Background()}
		if e := s.downloadZIP(bytes.NewReader(makeSecurityArchive(t, "index.html", "../escape")), dir); e == nil {
			t.Fatal("traversal accepted")
		}
		if _, e := os.Stat(filepath.Join(base, "escape")); !os.IsNotExist(e) {
			t.Fatalf("escape file exists or unexpected error: %v", e)
		}
	})
}
