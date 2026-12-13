package kova

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/beaglemoo/kova/internal/decisions"
)

// Classify on the request path without retaining paths, tokens or queries.
// A hit is evidence for training only. It never changes the HTTP response.
func sensitiveProbe(p string) bool {
	if len(p) > 8192 {
		return false
	}
	for _, part := range strings.Split(strings.ToLower(path.Clean(p)), "/") {
		switch part {
		case ".git", ".svn", ".hg", ".aws", ".ssh", ".env", "wp-config.php", "id_rsa", "id_ed25519":
			return true
		}
		if strings.HasPrefix(part, ".env.") {
			return true
		}
	}
	return false
}

// Recent address associations exist in memory only when the operator enables
// the feed. Eviction is per service. Never put addresses into state or logs.
type peer struct {
	ip   netip.Addr
	last time.Time
}
type feedHealth struct {
	Configured bool       `json:"configured"`
	Healthy    bool       `json:"healthy"`
	Last       *time.Time `json:"last_success,omitempty"`
}
type feed struct {
	mu        sync.Mutex
	peers     map[string]map[string]peer
	health    feedHealth
	refreshMu sync.Mutex
}

func (f *feed) status() feedHealth { f.mu.Lock(); defer f.mu.Unlock(); return f.health }
func (f *feed) remember(name, digest, addr string, now time.Time, maximum int) {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.peers == nil {
		f.peers = map[string]map[string]peer{}
	}
	clients := f.peers[name]
	if clients == nil {
		clients = map[string]peer{}
		f.peers[name] = clients
	}
	if _, ok := clients[digest]; !ok && len(clients) >= maximum {
		for old := range clients {
			delete(clients, old)
			break
		}
	}
	clients[digest] = peer{ip.Unmap(), now}
}

type interval struct{ from, until time.Time }

func (f *feed) matches(bans []decisions.Ban, now time.Time) func(string, string, time.Time) bool {
	// Index by prefix length so lookups remain bounded even for a large blocklist.
	networks := map[int]map[netip.Prefix][]interval{}
	for _, b := range bans {
		from := b.Start
		if from.IsZero() {
			from = now
		}
		if b.End.Before(now.Add(-7 * 24 * time.Hour)) {
			continue
		}
		bits := b.Network.Bits()
		if networks[bits] == nil {
			networks[bits] = map[netip.Prefix][]interval{}
		}
		networks[bits][b.Network.Masked()] = append(networks[bits][b.Network.Masked()], interval{from.Add(-5 * time.Minute), b.End.Add(5 * time.Minute)})
	}
	f.mu.Lock()
	recent := map[string]map[string]netip.Addr{}
	for name, clients := range f.peers {
		recent[name] = map[string]netip.Addr{}
		for digest, p := range clients {
			if now.Sub(p.last) > 15*time.Minute {
				delete(clients, digest)
				continue
			}
			recent[name][digest] = p.ip
		}
	}
	f.mu.Unlock()
	matched := map[string]map[string][]interval{}
	for name, clients := range recent {
		matched[name] = map[string][]interval{}
		for digest, ip := range clients {
			for bits, bucket := range networks {
				if bits > ip.BitLen() {
					continue
				}
				p := netip.PrefixFrom(ip, bits).Masked()
				if items := bucket[p]; len(items) > 0 {
					matched[name][digest] = append(matched[name][digest], items...)
				}
			}
		}
	}
	return func(name, client string, at time.Time) bool {
		for _, window := range matched[name][client] {
			if !at.Before(window.from) && !at.After(window.until) {
				return true
			}
		}
		return false
	}
}

func (a *App) refresh(ctx context.Context) error {
	if a.CrowdSecSource == "" {
		return nil
	}
	f := a.feed
	f.refreshMu.Lock()
	defer f.refreshMu.Unlock()
	now := time.Now().UTC()
	var err error
	if filepath.IsAbs(a.CrowdSecSource) {
		info, e := os.Stat(a.CrowdSecSource)
		if e != nil || !info.Mode().IsRegular() || info.ModTime().After(now.Add(time.Minute)) || now.Sub(info.ModTime()) > 3*time.Minute {
			err = errors.New("missing or stale CrowdSec snapshot")
		}
	}
	var bans []decisions.Ban
	if err == nil {
		bans, err = decisions.Fetch(ctx, a.CrowdSecSource, os.Getenv("KOVA_CROWDSEC_KEY"))
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Expire short-lived associations even when an external feed is offline.
	matches := f.matches(bans, now)
	if err == nil && len(bans) > 0 {
		if a.store.engine.Exclude(matches) > 0 {
			err = a.store.engine.Save()
		}
	}
	f.mu.Lock()
	f.health.Configured = true
	f.health.Healthy = err == nil
	if err == nil {
		f.health.Last = &now
	}
	f.mu.Unlock()
	if err != nil {
		a.store.failures.Add(1)
		return errors.New("CrowdSec training feed unavailable or stale. Check the source before training or promotion")
	}
	return nil
}
func (a *App) poll(ctx context.Context) {
	defer a.workers.Done()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		_ = a.refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
