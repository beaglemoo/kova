package kova

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/beaglemoo/kova/internal/guard"
	_ "modernc.org/sqlite"
)

type Event struct {
	Exclusion string    `json:"exclusion,omitempty"`
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	Service   string    `json:"service"`
	Client    string    `json:"client"`
	Method    string    `json:"method"`
	Route     string    `json:"route"`
	Status    int       `json:"status"`
	MS        float64   `json:"ms"`
	Action    string    `json:"action"`
	Reason    string    `json:"reason"`
	Score     float64   `json:"score"`
	Version   int       `json:"version"`
	Label     string    `json:"label"`
}
type totals struct {
	Requests uint64 `json:"requests"`
	Flagged  uint64 `json:"flagged"`
	Limited  uint64 `json:"limited"`
	Blocked  uint64 `json:"blocked"`
	RPM      int    `json:"rpm"`
	buckets  [60]int
	last     int64
}

func (t *totals) advance(now int64) {
	if now <= t.last {
		return
	}
	if now-t.last >= 60 {
		t.buckets = [60]int{}
		t.RPM = 0
	} else {
		for i := t.last + 1; i <= now; i++ {
			t.RPM -= t.buckets[i%60]
			t.buckets[i%60] = 0
		}
	}
	t.last = now
}

type alert struct {
	url   string
	event Event
}
type store struct {
	engine            *guard.Engine
	db                *sql.DB
	secret            [32]byte
	max               int
	start             time.Time
	mu                sync.Mutex
	counter           map[string]*totals
	dropped, failures atomic.Uint64
	queue             chan Event
	alerts            chan alert
	done              chan struct{}
	wg                sync.WaitGroup
	train             sync.Mutex
	explain           chan struct{}
}

func openStore(dir string, max int) (*store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "events.db"))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=1000; PRAGMA max_page_count=16384;
 CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, service TEXT, at INTEGER, event TEXT, label TEXT DEFAULT '');
 CREATE INDEX IF NOT EXISTS events_at ON events(at);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	eng, err := guard.New(dir, max)
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &store{engine: eng, db: db, max: max, start: time.Now(), secret: newSecret(), counter: map[string]*totals{}, queue: make(chan Event, 4096), alerts: make(chan alert, 32), done: make(chan struct{}), explain: make(chan struct{}, 1)}
	s.prune()
	rows, err := db.Query("SELECT id,json_extract(event,'$.status'),json_extract(event,'$.route') FROM events WHERE at>=?", time.Now().Add(-7*24*time.Hour).Unix())
	if err != nil {
		db.Close()
		return nil, err
	}
	statuses := map[string]guard.Outcome{}
	for rows.Next() {
		var id string
		var status guard.Outcome
		if err = rows.Scan(&id, &status.Status, &status.Route); err != nil {
			rows.Close()
			db.Close()
			return nil, err
		}
		statuses[id] = status
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		db.Close()
		return nil, err
	}
	eng.Backfill(statuses)
	s.wg.Add(2)
	go s.writer()
	go s.notify()
	return s, nil
}
func (s *store) Destruct() error {
	close(s.done)
	s.wg.Wait()
	return errors.Join(s.engine.Close(), s.db.Close())
}
func (s *store) record(e Event, webhook string) {
	now := time.Now().Unix()
	s.mu.Lock()
	t := s.counter[e.Service]
	if t == nil {
		t = &totals{}
		s.counter[e.Service] = t
	}
	t.advance(now)
	t.Requests++
	t.buckets[now%60]++
	t.RPM++
	switch e.Action {
	case "flag":
		t.Flagged++
	case "limit":
		t.Limited++
	case "block":
		t.Blocked++
	}
	s.mu.Unlock()
	select {
	case s.queue <- e:
	default:
		s.dropped.Add(1)
	}
	if webhook != "" && (e.Action == "limit" || e.Action == "block") {
		select {
		case s.alerts <- alert{webhook, e}:
		default:
			s.failures.Add(1)
		}
	}
}
func (s *store) stats(service string) totals {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.counter[service]; t != nil {
		t.advance(time.Now().Unix())
		return *t
	}
	return totals{}
}
func (s *store) prune() {
	if _, err := s.db.Exec("DELETE FROM events WHERE at < ? OR rowid <= (SELECT rowid FROM events ORDER BY rowid DESC LIMIT 1 OFFSET 50000)", time.Now().Add(-7*24*time.Hour).Unix()); err != nil {
		s.failures.Add(1)
	}
}
func (s *store) writer() {
	defer s.wg.Done()
	checkpoint := time.NewTicker(30 * time.Second)
	defer checkpoint.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	last := time.Now()
	n := 0
	for {
		stop := false
		select {
		case <-s.done:
			stop = true
		case <-checkpoint.C:
			if err := s.engine.Save(); err != nil {
				s.failures.Add(1)
			}
		case <-tick.C:
		}
		for size := len(s.queue); size > 0; size = len(s.queue) {
			count := min(size, 512)
			tx, err := s.db.Begin()
			for range count {
				e := <-s.queue
				if err == nil {
					var b []byte
					b, err = json.Marshal(e)
					if err == nil {
						_, err = tx.Exec("INSERT INTO events(id,service,at,event) VALUES(?,?,?,?)", e.ID, e.Service, e.Time.Unix(), string(b))
					}
				}
			}
			if err == nil {
				err = tx.Commit()
			} else if tx != nil {
				tx.Rollback()
			}
			if err != nil {
				s.dropped.Add(uint64(count))
			}
			n += count
			if n >= 1000 || time.Since(last) > time.Hour {
				s.prune()
				last = time.Now()
				n = 0
			}
			if !stop && len(s.queue) < 512 {
				break
			}
		}
		if stop {
			return
		}
		if time.Since(last) > time.Hour {
			s.prune()
			last = time.Now()
		}
	}
}
func (s *store) events(id string) ([]Event, error) {
	rows, err := s.db.Query("SELECT event,label FROM events WHERE at >= ? AND (?='' OR id=?) ORDER BY rowid DESC LIMIT 300", time.Now().Add(-7*24*time.Hour).Unix(), id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var raw string
		var label string
		var e Event
		if err := rows.Scan(&raw, &label); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			return nil, err
		}
		e.Label = label
		out = append(out, e)
	}
	return out, rows.Err()
}

var outbound = &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{MaxIdleConns: 4, IdleConnTimeout: time.Minute}}

func (s *store) notify() {
	defer s.wg.Done()
	sent := map[string]time.Time{}
	for {
		select {
		case <-s.done:
			return
		case x := <-s.alerts:
			e := x.event
			if time.Since(sent[e.Service]) < time.Minute {
				continue
			}
			sent[e.Service] = time.Now()
			text := fmt.Sprintf("Kova %s: %s, score %.1f, model %d", e.Service, e.Action, e.Score, e.Version)
			raw, _ := json.Marshal(map[string]any{"content": text, "message": text, "title": "Kova", "priority": 5, "topic": os.Getenv("KOVA_TOPIC")})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			req, err := http.NewRequestWithContext(ctx, "POST", x.url, bytes.NewReader(raw))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
				if token := os.Getenv("KOVA_WEBHOOK_TOKEN"); token != "" {
					req.Header.Set("Authorization", "Bearer "+token)
				}
				var resp *http.Response
				resp, err = outbound.Do(req)
				if err == nil {
					resp.Body.Close()
					if resp.StatusCode >= 300 {
						err = errors.New("notification rejected")
					}
				}
			}
			cancel()
			if err != nil {
				s.failures.Add(1)
			}
		}
	}
}
func (a *App) schedule(ctx context.Context) {
	defer a.workers.Done()
	t := time.NewTicker(time.Duration(a.TrainHours) * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := a.refresh(ctx); err != nil {
				continue
			}
			for name := range a.names {
				if ctx.Err() != nil {
					return
				}
				if a.store.train.TryLock() {
					_, err := a.store.engine.Train(name)
					a.store.train.Unlock()
					if err != nil {
						log.Printf("Kova scheduled training skipped for %s: %v", name, err)
					}
				}
			}
		}
	}
}
