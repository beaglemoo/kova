package kova

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func testApp(t *testing.T) *App {
	t.Helper()
	t.Setenv("KOVA_TOKEN", strings.Repeat("t", 32))
	a := &App{DataDir: t.TempDir()}
	if err := a.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	a.names["demo"] = 120
	s, err := openStore(a.DataDir, 50)
	if err != nil {
		t.Fatal(err)
	}
	a.store = s
	close(a.ready)
	t.Cleanup(func() {
		if err := s.Destruct(); err != nil {
			t.Error(err)
		}
	})
	return a
}
func TestConsole(t *testing.T) {
	a := testApp(t)
	for _, v := range []struct {
		path, method, body string
		auth               bool
		code               int
	}{
		{"/", "GET", "", false, 200}, {"/api/state", "GET", "", false, 401}, {"/metrics", "GET", "", false, 401}, {"/metrics", "GET", "", true, 200},
		{"/api/state", "GET", "", true, 200}, {"/api/train", "POST", `{"service":"demo"}`, true, 409}, {"/api/feedback", "POST", `{"service":"demo","id":"bad"}`, true, 404},
		{"/api/mode", "POST", `{"service":"demo","mode":"observe"}`, true, 200}, {"/api/mode", "POST", `{"service":"demo","mode":"bad"}`, true, 409}, {"/api/mode", "POST", `{"service":"other","mode":"block"}`, true, 404},
		{"/api/mode", "POST", `{"service":"demo","mode":"observe"}{}`, true, 400}} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(v.method, v.path, strings.NewReader(v.body))
		if v.auth {
			r.Header.Set("Authorization", "Bearer "+a.token)
		}
		a.routes().ServeHTTP(w, r)
		if w.Code != v.code || strings.Contains(w.Body.String(), a.token) {
			t.Errorf("%s got %d, wanted %d", v.path, w.Code, v.code)
		}
	}
}
func TestPrivacyAndStreaming(t *testing.T) {
	a := testApp(t)
	h := Handler{"demo", 120, a}
	r := httptest.NewRequest("POST", "http://example.test/api/private?key=private", strings.NewReader("private"))
	r.Header.Set("Authorization", "Bearer private")
	w := httptest.NewRecorder()
	err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		b, _ := io.ReadAll(r.Body)
		if string(b) != "private" {
			t.Error("body changed")
		}
		w.WriteHeader(201)
		io.WriteString(w, "ok")
		return http.NewResponseController(w).Flush()
	}))
	if err != nil || w.Code != 201 || !w.Flushed || w.Body.String() != "ok" {
		t.Fatalf("stream failure %v", err)
	}
	for n := 0; n < 100; n++ {
		events, e := a.store.events("")
		if e != nil {
			t.Fatal(e)
		}
		if len(events) > 0 {
			v := events[0]
			if v.Route != "api" || v.Status != 201 || len(v.Client) != 24 || strings.Contains(v.Client, "192.") {
				t.Fatalf("bad event %+v", v)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no persisted event")
}
func TestAnalyst(t *testing.T) {
	a := testApp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if bytes.Contains(b, []byte("sensitive")) || r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer model-key" {
			t.Error("unexpected model payload")
		}
		io.WriteString(w, `{"choices":[{"message":{"content":"<think>hidden</think>Review outcomes."}}]}`)
	}))
	defer srv.Close()
	a.ModelURL = srv.URL + "/v1"
	a.Model = "local"
	a.key = "model-key"
	out, err := a.explain(context.Background(), Event{Service: "sensitive", Client: "sensitive", ID: "sensitive", Route: "api"})
	if err != nil || out != "Review outcomes." {
		t.Fatalf("explain %q %v", out, err)
	}
	srv.Close()
	if _, err := a.explain(context.Background(), Event{}); err == nil {
		t.Fatal("expected unavailable analyst")
	}
}
func TestValidation(t *testing.T) {
	t.Setenv("KOVA_TOKEN", strings.Repeat("t", 32))
	for _, a := range []*App{{Listen: "0.0.0.0:9090"}, {ModelURL: "http://example.org/v1", Model: "q"}, {DataDir: "relative"}, {MaxClients: -1}, {Webhook: "http://example.org"}} {
		if a.Provision(caddy.Context{}) == nil {
			t.Fatal("unsafe settings accepted")
		}
	}
}
func TestQueuePressure(t *testing.T) {
	s := &store{queue: make(chan Event, 1), counter: map[string]*totals{}}
	s.record(Event{Service: "a"}, "")
	s.record(Event{Service: "a"}, "")
	if s.dropped.Load() != 1 || s.stats("a").Requests != 2 {
		t.Fatal("pressure accounting")
	}
}

func TestNotificationPrivacyAndCooldown(t *testing.T) {
	a := testApp(t)
	t.Setenv("KOVA_WEBHOOK_TOKEN", "alert-secret")
	t.Setenv("KOVA_TOPIC", "kova")
	delivered := make(chan string, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer alert-secret" {
			t.Error("wrong relay credential")
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		delivered <- string(b)
	}))
	defer server.Close()
	for i, service := range []string{"demo", "demo", "other"} {
		a.store.record(Event{ID: string(rune('a' + i)), Time: time.Now(), Service: service, Action: "block", Score: 80, Client: "hidden", Reason: "hidden"}, server.URL)
	}
	for _, service := range []string{"demo", "other"} {
		select {
		case body := <-delivered:
			if !strings.Contains(body, service) || strings.Contains(body, "hidden") {
				t.Fatalf("unexpected payload %s", body)
			}
		case <-time.After(time.Second):
			t.Fatal("missing webhook")
		}
	}
}

func TestProxyStillServesWithFailedTelemetry(t *testing.T) {
	a := testApp(t)
	if err := a.store.db.Close(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h := Handler{"demo", 100, a}
	if err := h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil), caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(204)
		return nil
	})); err != nil || w.Code != 204 {
		t.Fatal("proxy depended on DB", err)
	}
	for i := 0; i < 100; i++ {
		if a.store.dropped.Load() > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("telemetry failure was not counted")
}
