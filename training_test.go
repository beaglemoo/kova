package kova

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beaglemoo/kova/internal/decisions"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestTrainingOnly(t *testing.T) {
	a := testApp(t)
	h := Handler{"demo", 10, a}
	for _, p := range []string{"/ok", "/other/.GiT/config", "/next"} {
		w := httptest.NewRecorder()
		err := h.ServeHTTP(w, httptest.NewRequest("GET", p, nil), caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { w.WriteHeader(200); return nil }))
		if err != nil || w.Code != 200 {
			t.Fatal("affected request", err)
		}
	}
	s := a.services()[0]
	if s.Training.Reasons["probe"] != 3 || s.Blocked != 0 || s.Flagged != 0 || s.Mode != "observe" {
		t.Fatal(s)
	}
	if err := a.store.engine.Save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(a.DataDir, "state.json"))
	if strings.Contains(strings.ToLower(string(b)), ".git") {
		t.Fatal("persisted path")
	}
	if sensitiveProbe("/.well-known/acme-challenge") || sensitiveProbe("/.environment") {
		t.Fatal("incorrect probe classification")
	}
}

func TestFeedAndOutage(t *testing.T) {
	a := testApp(t)
	a.CrowdSecSource = filepath.Join(t.TempDir(), "feed.json")
	if err := os.WriteFile(a.CrowdSecSource, []byte(`[{"scope":"Ip","type":"ban","duration":"30m","value":"192.0.2.22"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	h := Handler{"demo", 120, a}
	hit := func() {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "192.0.2.22:1234"
		err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error { io.WriteString(w, "upstream"); return nil }))
		if err != nil || w.Body.String() != "upstream" {
			t.Fatal("proxy changed")
		}
	}
	hit()
	if a.services()[0].Training.Eligible != 1 {
		t.Fatal("eligible before refresh")
	}
	if err := a.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.services()[0].Training.Reasons["crowdsec"] != 1 || !a.feed.status().Healthy {
		t.Fatal("late ban missed")
	}
	raw, _ := os.ReadFile(filepath.Join(a.DataDir, "state.json"))
	if strings.Contains(string(raw), "192.0.2.22") {
		t.Fatal("persisted address")
	}
	old := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(a.CrowdSecSource, old, old); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"train", "promote"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/"+op, strings.NewReader(`{"service":"demo"}`))
		r.Header.Set("Authorization", "Bearer "+a.token)
		a.routes().ServeHTTP(w, r)
		if w.Code != 503 || a.feed.status().Healthy {
			t.Fatalf("stale snapshot allowed %s", op)
		}
	}
	hit()
	if a.services()[0].Training.Reasons["crowdsec"] != 1 {
		t.Fatal("lost ban")
	}
}
func TestBanBoundaries(t *testing.T) {
	var f feed
	now := time.Now()
	f.remember("svc", "a", "2001:db8::23", now, 100)
	f.remember("svc", "b", "2001:db9::23", now, 100)
	m := f.matches([]decisions.Ban{{Network: netip.MustParsePrefix("2001:db8::/64"), Start: now, End: now.Add(time.Minute)}}, now)
	if !m("svc", "a", now.Add(-4*time.Minute)) || m("other", "a", now) || m("svc", "b", now) || m("svc", "a", now.Add(-6*time.Minute)) || m("svc", "a", now.Add(7*time.Minute)) {
		t.Fatal("wrong scope or time")
	}
}
func TestCrowdSecSourceConfig(t *testing.T) {
	t.Setenv("KOVA_TOKEN", strings.Repeat("z", 32))
	t.Setenv("KOVA_CROWDSEC_KEY", "")
	for _, src := range []string{"relative", "http://example.org", "https://example.org", "https://user:pwd@example.org"} {
		a := App{CrowdSecSource: src}
		if a.Provision(caddy.Context{}) == nil {
			t.Fatal(src)
		}
	}
}
