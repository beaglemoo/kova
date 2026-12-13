// Package kova provides a behavioural HTTP handler and a local Caddy app.
package kova

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var Version = "dev"
var pool = caddy.NewUsagePool()
var validName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")

func init() {
	caddy.RegisterModule(App{})
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterGlobalOption("kova_console", parseApp)
	httpcaddyfile.RegisterHandlerDirective("kova", parseHandler)
	httpcaddyfile.RegisterDirectiveOrder("kova", httpcaddyfile.Before, "reverse_proxy")
}

type App struct {
	CrowdSecSource string `json:"crowdsec_source,omitempty"`
	feed           *feed
	workers        *sync.WaitGroup
	Listen         string `json:"listen,omitempty"`
	DataDir        string `json:"data_dir,omitempty"`
	MaxClients     int    `json:"max_clients,omitempty"`
	Model          string `json:"model,omitempty"`
	ModelURL       string `json:"model_url,omitempty"`
	Webhook        string `json:"webhook,omitempty"`
	TrainHours     int    `json:"train_hours,omitempty"`
	token, key     string
	names          map[string]int
	store          *store
	ready          chan struct{}
	srv            *http.Server
	cancel         context.CancelFunc
}
type Handler struct {
	Service string `json:"service"`
	Rate    int    `json:"rate"`
	app     *App
}

func (App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "kova_console", New: func() caddy.Module { return new(App) }}
}
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.kova", New: func() caddy.Module { return new(Handler) }}
}

func parseApp(d *caddyfile.Dispenser, existing any) (any, error) {
	d.Next()
	if existing != nil || d.NextArg() {
		return nil, d.ArgErr()
	}
	a := new(App)
	for d.NextBlock(0) {
		name := d.Val()
		var v string
		if !d.AllArgs(&v) {
			return nil, d.ArgErr()
		}
		switch name {
		case "crowdsec_source":
			a.CrowdSecSource = v
		case "listen":
			a.Listen = v
		case "data_dir":
			a.DataDir = v
		case "model":
			a.Model = v
		case "model_url":
			a.ModelURL = v
		case "webhook":
			a.Webhook = v
		case "max_clients", "train_hours":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return nil, d.ArgErr()
			}
			if name == "max_clients" {
				a.MaxClients = n
			} else {
				a.TrainHours = n
			}
		default:
			return nil, d.Errf("unknown kova_console option %q", name)
		}
	}
	return httpcaddyfile.App{Name: "kova_console", Value: caddyconfig.JSON(a, nil)}, nil
}
func parseHandler(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h.Next()
	var name, r string
	if !h.AllArgs(&name, &r) || h.NextBlock(0) {
		return nil, h.ArgErr()
	}
	n, err := strconv.Atoi(r)
	if err != nil {
		return nil, h.ArgErr()
	}
	return &Handler{Service: name, Rate: n}, nil
}
func (h *Handler) Provision(ctx caddy.Context) error {
	if !validName.MatchString(h.Service) || h.Rate < 1 || h.Rate > 10000000 {
		return errors.New("invalid service name or rate")
	}
	app, err := ctx.AppIfConfigured("kova_console")
	if err != nil {
		return fmt.Errorf("configure kova_console: %w", err)
	}
	h.app = app.(*App)
	if old, ok := h.app.names[h.Service]; ok && old != h.Rate {
		return errors.New("inconsistent service rate")
	}
	h.app.names[h.Service] = h.Rate
	return nil
}
func (a *App) Provision(ctx caddy.Context) error {
	a.ready = make(chan struct{})
	a.feed = &feed{health: feedHealth{Configured: a.CrowdSecSource != ""}}
	a.workers = new(sync.WaitGroup)
	if src := a.CrowdSecSource; src != "" && !filepath.IsAbs(src) {
		u, err := url.Parse(src)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()))) {
			return errors.New("crowdsec_source requires an absolute file, HTTPS or loopback HTTP")
		}
		if os.Getenv("KOVA_CROWDSEC_KEY") == "" {
			return errors.New("set KOVA_CROWDSEC_KEY for LAPI")
		}
	}
	a.names = map[string]int{}
	if a.Listen == "" {
		a.Listen = "127.0.0.1:9090"
	}
	addr, err := netip.ParseAddrPort(a.Listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return errors.New("console requires loopback IP:port")
	}
	if a.MaxClients == 0 {
		a.MaxClients = 10000
	}
	if a.MaxClients < 1 || a.MaxClients > 1000000 || a.TrainHours < 0 || a.TrainHours > 8760 {
		return errors.New("invalid client or schedule limit")
	}
	if a.DataDir == "" {
		a.DataDir = filepath.Join(caddy.AppDataDir(), "kova")
	}
	if !filepath.IsAbs(a.DataDir) {
		return errors.New("use absolute data_dir")
	}
	a.DataDir = filepath.Clean(a.DataDir)
	a.token = os.Getenv("KOVA_TOKEN")
	a.key = os.Getenv("KOVA_MODEL_KEY")
	if len(a.token) < 24 {
		return errors.New("set KOVA_TOKEN to at least 24 random characters")
	}
	if (a.Model == "") != (a.ModelURL == "") {
		return errors.New("configure both model and model_url")
	}
	for _, v := range []string{a.ModelURL, a.Webhook} {
		if v == "" {
			continue
		}
		u, e := url.Parse(v)
		if e != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()))) {
			return errors.New("use HTTPS or loopback HTTP for integrations")
		}
	}
	return nil
}
func (a *App) Start() error {
	raw, _, err := pool.LoadOrNew(a.DataDir, func() (caddy.Destructor, error) { return openStore(a.DataDir, a.MaxClients) })
	if err != nil {
		return err
	}
	a.store = raw.(*store)
	if a.store.max != a.MaxClients {
		pool.Delete(a.DataDir)
		return errors.New("restart to change max_clients")
	}
	addr, _ := caddy.ParseNetworkAddress(a.Listen)
	ctx, cancel := context.WithCancel(context.Background())
	l, err := addr.Listen(ctx, 0, net.ListenConfig{})
	if err != nil {
		cancel()
		pool.Delete(a.DataDir)
		return err
	}
	a.cancel = cancel
	close(a.ready)
	a.srv = &http.Server{Handler: a.routes(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, BaseContext: func(net.Listener) context.Context { return ctx }}
	go a.srv.Serve(l.(net.Listener))
	if a.CrowdSecSource != "" {
		a.workers.Add(1)
		go a.poll(ctx)
	}
	if a.TrainHours > 0 {
		a.workers.Add(1)
		go a.schedule(ctx)
	}
	return nil
}
func (a *App) Stop() error {
	if a.cancel != nil {
		a.cancel()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return a.srv.Shutdown(ctx)
	}
	return nil
}
func (a *App) Cleanup() error {
	if a.cancel != nil {
		a.workers.Wait()
		_, err := pool.Delete(a.DataDir)
		return err
	}
	return nil
}

func category(path string) string {
	if path == "/" {
		return "root"
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".css", ".png", ".webp", ".svg", ".woff2", ".jpg", ".ico":
		return "asset"
	case ".mp4", ".mkv", ".ts", ".m3u8", ".mp3", ".m4s":
		return "media"
	}
	switch strings.ToLower(strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)[0]) {
	case "api", "graphql", "v1", "v2":
		return "api"
	case "auth", "login", "oauth", "oauth2", "signin":
		return "auth"
	}
	return "other"
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	a := h.app
	select {
	case <-a.ready:
	default:
		return caddyhttp.Error(http.StatusServiceUnavailable, errors.New("Kova starting"))
	}
	s := a.store
	start := time.Now().UTC()
	ip, _ := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string)
	if ip == "" {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	mac := hmac.New(sha256.New, s.secret[:])
	fmt.Fprint(mac, h.Service, "|", start.Format("2006-01-02"), "|", ip)
	client := hex.EncodeToString(mac.Sum(nil)[:12])
	method := r.Method
	switch method {
	case "GET", "POST", "PUT", "HEAD", "OPTIONS", "PATCH", "DELETE", "CONNECT":
	default:
		method = "OTHER"
	}
	route := category(r.URL.Path)
	d := s.engine.CheckRequest(h.Service, client, method, route, h.Rate, sensitiveProbe(r.URL.Path))
	if a.CrowdSecSource != "" {
		a.feed.remember(h.Service, client, ip, start, a.MaxClients)
	}
	status := 0
	defer func() {
		duration := time.Since(start)
		s.engine.FinishID(d.ID, status, duration)
		event := Event{ID: d.ID, Time: start, Service: h.Service, Client: client, Method: method, Route: route, Status: status, MS: float64(duration.Microseconds()) / 1000, Action: string(d.Action), Reason: d.Reason, Score: d.Score, Version: d.Version}
		s.record(event, a.Webhook)
	}()
	switch d.Action {
	case "limit":
		status = 429
		w.Header().Set("Retry-After", "60")
	case "block":
		status = 403
	default:
		rec := caddyhttp.NewResponseRecorder(w, nil, nil)
		err := next.ServeHTTP(rec, r)
		status = rec.Status()
		if err == nil && status == 0 {
			status = 200
		}
		return err
	}
	http.Error(w, http.StatusText(status), status)
	return nil
}
func newSecret() (s [32]byte) { rand.Read(s[:]); return }
