package kova

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gorilla/websocket"
)

func TestTransport(t *testing.T) {
	a := testApp(t)
	h := Handler{"demo", 120, a}
	payload := bytes.Repeat([]byte("data"), 256*1024)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/socket":
			ws, e := new(websocket.Upgrader).Upgrade(w, r, nil)
			if e != nil {
				t.Error(e)
				return
			}
			defer ws.Close()
			kind, b, e := ws.ReadMessage()
			if e != nil {
				t.Error(e)
				return
			}
			if e = ws.WriteMessage(kind, b); e != nil {
				t.Error(e)
			}
		case "/upload":
			io.Copy(w, r.Body)
		case "/signin":
			http.Redirect(w, r, "/login", 302)
		case "/missing":
			http.NotFound(w, r)
		default:
			http.ServeContent(w, r, "clip.mp4", time.Unix(1, 0), bytes.NewReader(payload))
		}
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	upstream := httputil.NewSingleHostReverseProxy(u)
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { upstream.ServeHTTP(w, r); return nil })
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h.ServeHTTP(w, r, next); err != nil {
			t.Error(err)
		}
	}))
	front.EnableHTTP2 = true
	front.StartTLS()
	defer front.Close()
	client := front.Client()
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	check := func(method, path string, status int) {
		req, _ := http.NewRequest(method, front.URL+path, nil)
		if path == "/clip.mp4" {
			req.Header.Set("Range", "bytes=64-191")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(resp.Body)
		if e != nil || resp.ProtoMajor != 2 || resp.StatusCode != status {
			t.Errorf("unexpected %s %s %v", resp.Proto, resp.Status, e)
		}
		if status == 206 && !bytes.Equal(b, payload[64:192]) {
			t.Error("range mismatch")
		}
	}
	check("GET", "/signin", 302)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); check("GET", "/clip.mp4", 206); check("GET", "/missing", 404) }()
	}
	wg.Wait()
	res, err := client.Post(front.URL+"/upload", "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, e := io.ReadAll(res.Body)
	if e != nil || !bytes.Equal(out, payload) {
		t.Fatal("upload changed")
	}
	dialer := websocket.Dialer{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone(), HandshakeTimeout: 5 * time.Second}
	dialer.TLSClientConfig.NextProtos = []string{"http/1.1"}
	ws, _, err := dialer.Dial("wss"+front.URL[5:]+"/socket", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err = ws.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	_, echo, err := ws.ReadMessage()
	if err != nil || string(echo) != "hello" {
		t.Fatal(fmt.Sprint("upgrade failed ", err))
	}
}
