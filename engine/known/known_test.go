package known

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const sample = `{"vulns":[
 {"id":"GO-2026-4440","aliases":["CVE-2025-47911","GHSA-w4gw-w5jq-g9jh"],"summary":"Quadratic parsing complexity in golang.org/x/net/html",
  "affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.45.0"}]}],
   "ecosystem_specific":{"imports":[{"path":"golang.org/x/net/html","symbols":["Parse","ParseFragment"]}]}}]},
 {"id":"GO-2021-0238","summary":"Infinite loop in parsing","affected":[{"ranges":[{"events":[{"fixed":"0.0.0-20210520170846-37e1c6afe023"}]}],
   "ecosystem_specific":{"imports":[{"path":"golang.org/x/net/html","symbols":["ParseFragment"]}]}}]},
 {"id":"GO-2022-0000","summary":"other package","affected":[{"ecosystem_specific":{"imports":[{"path":"golang.org/x/net/http2","symbols":["Parse"]}]}}]}
]}`

func TestParse(t *testing.T) {
	got, err := parse([]byte(sample), "golang.org/x/net/html", "Parse", WordsFor("superlinear-cost"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d advisories, want 2 (the http2 one is another package)", len(got))
	}
	if got[0].ID != "GO-2026-4440" || !got[0].SymbolMatch || !got[0].Relevant {
		t.Errorf("first = %+v, want the symbol match first", got[0])
	}
	if got[1].SymbolMatch {
		t.Errorf("GO-2021-0238 lists ParseFragment, not Parse")
	}
	if s := got[0].Short(); !strings.Contains(s, "CVE-2025-47911") || !strings.Contains(s, "fixed in 0.45.0") {
		t.Errorf("short = %q", s)
	}
}

func TestLookupSendsOnlyModule(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 4096)
		n, _ := r.Body.Read(b)
		body = string(b[:n])
		_, _ = w.Write([]byte(sample))
	}))
	defer srv.Close()
	got, err := Lookup(context.Background(), srv.URL, "golang.org/x/net", "golang.org/x/net/html", "Parse", nil)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v, %v", got, err)
	}
	if body != `{"package":{"ecosystem":"Go","name":"golang.org/x/net"}}` {
		t.Errorf("request body = %s", body)
	}
}

// TestLiveOSV talks to the real OSV service; run it with CRBXFZ_LIVE=1.
func TestLiveOSV(t *testing.T) {
	if os.Getenv("CRBXFZ_LIVE") == "" {
		t.Skip("set CRBXFZ_LIVE=1 to query api.osv.dev")
	}
	got, err := Lookup(context.Background(), DefaultURL, "golang.org/x/net", "golang.org/x/net/html", "Parse", WordsFor("superlinear-cost"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range got {
		t.Log(a.Short())
	}
	if len(got) == 0 || !got[0].Relevant {
		t.Errorf("expected a relevant advisory first, got %+v", got)
	}
}
