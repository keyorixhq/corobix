package main

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeProxy(t *testing.T) *httptest.Server {
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	for name, body := range map[string]string{
		"example.com/M@v1.2.0/go.mod": "module example.com/M\n",
		"example.com/M@v1.2.0/a/a.go": "package a\n",
		"other.com/x@v9.9.9/evil.go":   "package x\n",
	} {
		w, _ := zw.Create(name)
		w.Write([]byte(body))
	}
	zw.Close()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.com/!m/@latest":
			w.Write([]byte(`{"Version":"v1.2.0","Time":"2026-01-01T00:00:00Z"}`))
		case "/example.com/!m/@v/v1.2.0.zip":
			w.Write(zb.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestFetchLatestAndDownload(t *testing.T) {
	srv := fakeProxy(t)
	defer srv.Close()
	v, err := fetchLatest(srv.URL, "example.com/M")
	if err != nil || v != "v1.2.0" {
		t.Fatalf("fetchLatest = %q, %v", v, err)
	}
	if _, err := fetchLatest(srv.URL, "example.com/none"); err == nil {
		t.Error("an unknown module should fail")
	}
	dst := t.TempDir()
	if err := downloadModule(srv.URL, "example.com/M", "v1.2.0", dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "a", "a.go")); err != nil {
		t.Error("module file not unpacked:", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "evil.go")); err == nil {
		t.Error("a file outside the module prefix must be skipped")
	}
}

func TestNewerVer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{{"v1.3.9", "v1.3.6", true}, {"v1.3.6", "v1.3.9", false}, {"v1.3.6", "v1.3.6", false}, {"v0.63.0", "v0.0.0-20210520170846-37e1c6afe023", true}, {"master", "v1.0.0", false}}
	for _, c := range cases {
		if got := newerVer(c.a, c.b); got != c.want {
			t.Errorf("newerVer(%s, %s) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
	if !strings.Contains(joinNote("a", "b"), "a; b") || joinNote("", "b") != "b" {
		t.Error("joinNote")
	}
}
