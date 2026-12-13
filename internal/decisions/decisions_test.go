package decisions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFetchSnapshotForms(t *testing.T) {
	dir := t.TempDir()
	for name, source := range map[string]string{
		"decisions": `[{"type":"ban","scope":"ip","value":"198.51.100.8","until":"2026-12-14T00:00:00Z"},{"type":"captcha","scope":"ip","value":"203.0.113.1"}]`,
		"alerts":    `[{"start_at":"2026-12-12T00:00:00Z","decisions":[{"type":"ban","scope":"Range","value":"203.0.113.7/24","until":"2026-12-12T04:00:00Z"},{"type":"ban","scope":"Ip","value":"bad","until":"2026-12-12T02:00:00Z"}]},{"decisions":[]}]`,
	} {
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		bans, err := Fetch(context.Background(), path, "")
		if err != nil || len(bans) != 1 {
			t.Fatalf("%s: %#v %v", name, bans, err)
		}
		if bans[0].Network.String() == "203.0.113.0/24" && !bans[0].End.Equal(time.Date(2026, 12, 12, 4, 0, 0, 0, time.UTC)) {
			t.Fatal(bans[0])
		}
	}
}

func TestLAPI(t *testing.T) {
	var auth string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("X-Api-Key")
		if r.URL.Path != "/base/v1/decisions/stream" || r.URL.Query().Get("startup") != "true" {
			t.Error(r.URL.String())
		}
		_, _ = w.Write([]byte(`{"new":[{"type":"ban","scope":"Ip","value":"127.0.0.2","duration":"4h"}],"deleted":[]}`))
	}))
	defer s.Close()
	bans, err := Fetch(context.Background(), s.URL+"/base", "top-secret")
	if err != nil || len(bans) != 1 || auth != "top-secret" {
		t.Fatalf("%#v %v %q", bans, err, auth)
	}
}

func TestStreamGroupedAndHistoricalDuration(t *testing.T) {
	reference := time.Date(2026, 12, 12, 3, 0, 0, 0, time.UTC)
	bans, err := decode([]byte(`{"new":[{"scope":"Range","decisions":[{"value":"192.0.2.7/24","duration":"4h"}]}]}`), reference)
	if err != nil || len(bans) != 1 || bans[0].Network.String() != "192.0.2.0/24" || !bans[0].End.Equal(reference.Add(4*time.Hour)) {
		t.Fatalf("%#v %v", bans, err)
	}
	bans, err = decode([]byte(`[{"type":"ban","scope":"Ip","value":"192.0.2.8","duration":"-2h","simulated":false},{"type":"ban","scope":"Ip","value":"192.0.2.9","until":"2026-12-14T00:00:00Z","simulated":true}]`), reference)
	if err != nil || len(bans) != 1 || !bans[0].End.Equal(reference.Add(-2*time.Hour)) || !bans[0].Start.Equal(reference) {
		t.Fatalf("%#v %v", bans, err)
	}
	for _, payload := range []string{`{"new":null,"deleted":[]}`, `{"new":[]}`, `[]`} {
		if b, err := decode([]byte(payload), reference); err != nil || len(b) != 0 {
			t.Fatal("empty stream", b, err)
		}
	}
	b, err := decode([]byte(`[{"start_at":"2026-12-12T00:00:00Z"},{"start_at":"2026-12-12T00:30:00Z","decisions":[{"scope":"Ip","value":"192.0.2.99","type":"ban","duration":"-1h"}]}]`), reference)
	if err != nil || len(b) != 1 || !b[0].Start.Equal(reference.Add(-150*time.Minute)) || !b[0].End.Equal(reference.Add(-time.Hour)) {
		t.Fatal(b, err)
	}
}

func TestRejectsUnsafeAndMalformed(t *testing.T) {
	for _, source := range []string{"http://example.test", "https://user@example.test", "relative.json"} {
		if _, err := Fetch(context.Background(), source, "secret"); err == nil {
			t.Fatal(source)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte(`[{"type":"ban"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	bans, err := Fetch(context.Background(), path, "")
	if err != nil || len(bans) != 0 {
		t.Fatalf("%#v %v", bans, err)
	}
	path = filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(path, []byte(`{`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Fetch(context.Background(), path, ""); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal(err)
	}
}

func TestNoRedirect(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.test", http.StatusFound)
	}))
	defer s.Close()
	if _, err := Fetch(context.Background(), s.URL, "secret"); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatal(err)
	}
}
