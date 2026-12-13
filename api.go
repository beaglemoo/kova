package kova

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/beaglemoo/kova/internal/guard"
)

//go:embed web/*
var assets embed.FS

type serviceView struct {
	Name string `json:"name"`
	Rate int    `json:"rate"`
	guard.Summary
	totals
}

func (a *App) services() []serviceView { return a.summarize(nil) }
func (a *App) summarize(ids map[string]string) []serviceView {
	out := []serviceView{}
	for name, rate := range a.names {
		out = append(out, serviceView{name, rate, a.store.engine.SnapshotWithReasons(name, ids), a.store.stats(name)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
func respond(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, code int, msg string) {
	respond(w, code, map[string]string{"error": msg})
}
func (a *App) routes() http.Handler {
	sub, _ := fs.Sub(assets, "web")
	files := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/metrics" {
			files.ServeHTTP(w, r)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+a.token)) != 1 {
			problem(w, 401, "Invalid operator token")
			return
		}
		if r.URL.Path == "/metrics" && r.Method == "GET" {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			health := a.feed.status()
			if health.Configured {
				ok := 0
				if health.Healthy {
					ok = 1
				}
				fmt.Fprintf(w, "kova_crowdsec_feed_healthy %d\n", ok)
			}
			for _, s := range a.services() {
				fmt.Fprintf(w, "kova_training_eligible{service=%q} %d\nkova_training_excluded{service=%q} %d\n", s.Name, s.Training.Eligible, s.Name, s.Training.Excluded)
				for key, value := range s.Training.Reasons {
					fmt.Fprintf(w, "kova_training_exclusions{service=%q,reason=%q} %d\n", s.Name, key, value)
				}
				for k, n := range map[string]uint64{"requests_total": s.Requests, "flagged_total": s.Flagged, "limited_total": s.Limited, "blocked_total": s.Blocked, "clients": uint64(s.Clients), "samples": uint64(s.Samples), "model_version": uint64(s.Version), "rpm": uint64(s.RPM)} {
					fmt.Fprintf(w, "kova_%s{service=%q} %d\n", k, s.Name, n)
				}
			}
			fmt.Fprintf(w, "kova_dropped_total %d\nkova_background_errors_total %d\n", a.store.dropped.Load(), a.store.failures.Load())
			return
		}
		if r.URL.Path == "/api/state" && r.Method == "GET" {
			events, err := a.store.events("")
			if err != nil {
				problem(w, 503, "Event store unavailable")
				return
			}
			current := events[:0]
			for _, e := range events {
				if _, ok := a.names[e.Service]; ok {
					current = append(current, e)
				}
			}
			ids := map[string]string{}
			for _, e := range current {
				ids[e.ID] = "unavailable"
			}
			views := a.summarize(ids)
			for i := range current {
				current[i].Exclusion = ids[current[i].ID]
			}
			respond(w, 200, map[string]any{"services": views, "crowdsec": a.feed.status(), "events": current, "model": a.Model, "version": Version, "uptime": int(time.Since(a.store.start).Seconds()), "dropped": a.store.dropped.Load(), "failures": a.store.failures.Load()})
			return
		}
		if r.Method != "POST" {
			problem(w, 405, "POST required")
			return
		}
		var q struct{ Service, Mode, ID, Label string }
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
			problem(w, 400, "Invalid JSON")
			return
		}
		if _, ok := a.names[q.Service]; !ok {
			problem(w, 404, "Unknown service")
			return
		}
		s := a.store
		if r.URL.Path == "/api/train" || r.URL.Path == "/api/promote" {
			if err := a.refresh(r.Context()); err != nil {
				problem(w, 503, err.Error())
				return
			}
		}
		var err error
		msg := "Saved"
		switch r.URL.Path {
		case "/api/train":
			if !s.train.TryLock() {
				problem(w, 409, "Training in progress")
				return
			}
			defer s.train.Unlock()
			var report guard.Report
			report, err = s.engine.Train(q.Service)
			msg = fmt.Sprintf("Candidate %d trained on %d samples. %d held out.", report.Version, report.Train, report.Test)
		case "/api/replay":
			if !s.train.TryLock() {
				problem(w, 409, "Training in progress")
				return
			}
			defer s.train.Unlock()
			var report guard.Report
			report, err = s.engine.Replay(q.Service)
			msg = fmt.Sprintf("Replayed %d samples. Candidate flagged %d, active flagged %d.", report.Test, report.Combined, report.Active)
		case "/api/promote":
			err = s.engine.Promote(q.Service)
			msg = "Candidate promoted"
		case "/api/rollback":
			err = s.engine.Rollback(q.Service)
			msg = "Previous model restored"
		case "/api/mode":
			err = s.engine.SetMode(q.Service, q.Mode)
		case "/api/explain", "/api/feedback":
			entries, e := s.events(q.ID)
			if q.ID == "" || e != nil || len(entries) != 1 || entries[0].Service != q.Service {
				problem(w, 404, "Unknown event")
				return
			}
			if r.URL.Path == "/api/explain" {
				select {
				case s.explain <- struct{}{}:
					defer func() { <-s.explain }()
				default:
					problem(w, 429, "Analyst busy")
					return
				}
				msg, err = a.explain(r.Context(), entries[0])
			} else {
				if q.Label != "benign" && q.Label != "threat" {
					problem(w, 400, "Expected benign or threat")
					return
				}
				err = s.engine.Feedback(q.ID, q.Label)
				if err == nil {
					_, err = s.db.Exec("UPDATE events SET label=? WHERE id=?", q.Label, q.ID)
				}
			}
		default:
			problem(w, 404, "Unknown operation")
			return
		}
		if err == nil && r.URL.Path != "/api/explain" {
			err = s.engine.Save()
		}
		if err != nil {
			problem(w, 409, err.Error())
			return
		}
		respond(w, 200, map[string]string{"message": msg})
	})
}
func (a *App) explain(ctx context.Context, e Event) (string, error) {
	if a.Model == "" {
		return "", errors.New("no analyst configured")
	}
	evidence, _ := json.Marshal(map[string]any{"method": e.Method, "route_category": e.Route, "response": e.Status, "elapsed_ms": e.MS, "action": e.Action, "reason": e.Reason, "anomaly_score": e.Score, "model_version": e.Version})
	payload, _ := json.Marshal(map[string]any{"model": a.Model, "temperature": 0.1, "max_tokens": 480, "stream": false, "chat_template_kwargs": map[string]bool{"enable_thinking": false}, "messages": []map[string]string{
		{"role": "system", "content": "Explain a proxy decision to an operator in three short sentences. Use only the supplied evidence. A rarity score is not a probability. Status is observed after the decision. State uncertainty and one safe follow-up. No commands, links, or policies."},
		{"role": "user", "content": string(evidence)}}})
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(a.ModelURL, "/")+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return "", errors.New("invalid analyst endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	if a.key != "" {
		req.Header.Set("Authorization", "Bearer "+a.key)
	}
	res, err := outbound.Do(req)
	if err != nil {
		return "", errors.New("analyst unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", fmt.Errorf("analyst returned HTTP %d", res.StatusCode)
	}
	var data struct {
		Choices []struct{ Message struct{ Content string } }
	}
	if json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&data) != nil || len(data.Choices) == 0 {
		return "", errors.New("invalid analyst response")
	}
	answer := data.Choices[0].Message.Content
	if _, tail, found := strings.Cut(answer, "</think>"); found {
		answer = tail
	}
	answer = strings.TrimSpace(answer)
	if answer == "" || strings.Contains(answer, "<think>") {
		return "", errors.New("analyst returned no final answer")
	}
	return answer, nil
}
