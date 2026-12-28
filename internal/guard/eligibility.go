package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Eligibility is independent of the serving policy. Never change an HTTP
// verdict based on a training exclusion.
type Eligibility struct {
	Eligible int            `json:"eligible"`
	Excluded int            `json:"excluded"`
	Reasons  map[string]int `json:"reasons"`
}

type evidence struct {
	Asset  bool `json:"asset,omitempty"`
	Status int  `json:"status,omitempty"`
	Probe  bool `json:"probe,omitempty"`
	Ban    bool `json:"ban,omitempty"`
	Media  bool `json:"media,omitempty"`
}

type window struct {
	recent, failures []int
	misses           int
	probe, burst     time.Time
}

func miss(x sample) bool {
	return !x.Media && (x.Status == 401 || x.Status == 403 || x.Status == 404)
}

// Classify a frozen snapshot in two passes. The reverse pass catches the
// beginning of an episode, including successful requests before a probe.
// The forward pass also covers the lifetime of the affected feature history.
func screen(xs []sample, labels map[string]Feedback) (Eligibility, []string) {
	stats := Eligibility{Reasons: map[string]int{}}
	reasons := make([]string, len(xs))
	clients := map[string]*window{}
	bursts := make([]bool, len(xs))
	for i, x := range xs {
		w := clients[x.Client]
		if w == nil {
			w = &window{}
			clients[x.Client] = w
		}
		for len(w.recent) > 0 && x.At.Sub(xs[w.recent[0]].At) > 30*time.Second {
			if miss(xs[w.recent[0]]) {
				w.misses--
			}
			w.recent = w.recent[1:]
		}
		w.recent = append(w.recent, i)
		if miss(x) {
			w.misses++
			w.failures = append(w.failures, i)
			for x.At.Sub(xs[w.failures[0]].At) > time.Minute {
				w.failures = w.failures[1:]
			}
		}
		if x.Probe {
			w.probe = x.At.Add(5 * time.Minute)
		}
		if miss(x) && ((w.misses >= 12 && w.misses*10 >= len(w.recent)*7) || len(w.failures) >= 30) {
			bursts[i] = true
			w.burst = x.At.Add(5 * time.Minute)
		}
		if !x.At.After(w.probe) {
			reasons[i] = "probe"
		} else if !x.At.After(w.burst) {
			reasons[i] = "error_burst"
		}
	}
	// Use only original trigger times to extend backwards. Extending already
	// classified rows would spread a single incident through the whole history.
	earlier := map[string]time.Time{}
	probes := map[string]time.Time{}
	for i := len(xs) - 1; i >= 0; i-- {
		x := xs[i]
		if x.Probe {
			probes[x.Client] = x.At.Add(-5 * time.Minute)
		}
		if bursts[i] {
			earlier[x.Client] = x.At.Add(-5 * time.Minute)
		}
		switch {
		case labels[x.ID] == "threat":
			reasons[i] = "threat"
		case x.Ban:
			reasons[i] = "crowdsec"
		case x.Status < 100 || x.Status == 499 || x.Status >= 500:
			reasons[i] = "incomplete"
		case labels[x.ID] == "benign":
			reasons[i] = ""
		case !probes[x.Client].IsZero() && !x.At.Before(probes[x.Client]):
			reasons[i] = "probe"
		case reasons[i] != "": // already classified
		case !earlier[x.Client].IsZero() && !x.At.Before(earlier[x.Client]):
			reasons[i] = "error_burst"
		case x.Flagged:
			reasons[i] = "flagged"
		}
		if reasons[i] == "" {
			stats.Eligible++
		} else {
			stats.Excluded++
			stats.Reasons[reasons[i]]++
		}
	}
	return stats, reasons
}

// Bind a candidate to the exact eligible prefix that supplied the training
// and calibration rows. A delayed decision can invalidate it before promotion.
func signature(xs []sample, reasons []string, cut int) string {
	h := sha256.New()
	for i, x := range xs[:cut] {
		if reasons[i] == "" {
			h.Write([]byte(x.ID))
			h.Write([]byte{0})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *serviceState) copyInputs() ([]sample, map[string]Feedback) {
	labels := make(map[string]Feedback, len(s.Feedback))
	for k, v := range s.Feedback {
		labels[k] = v
	}
	return append([]sample(nil), s.Samples...), labels
}

// Backfill asset categories and outcomes recoverable from the local event database. Old
// snapshots with no matching row stay excluded as incomplete.
type Outcome struct {
	Status int
	Route  string
}

func (e *Engine) Backfill(status map[string]Outcome) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.services {
		for i, x := range s.Samples {
			n, ok := status[x.ID]
			if !ok {
				continue
			}
			if n.Route == "asset" && !x.Asset {
				s.Samples[i].Asset = true
				e.dirty++
			}
			if x.Status == 0 && n.Status != 0 {
				s.Samples[i].Status = n.Status
				s.Samples[i].Media = n.Route == "media" || n.Route == "asset"
				e.dirty++
			}
		}
	}
}

// Exclude marks retained samples permanently. The callback receives only
// pseudonymous identifiers and times. It runs on the background worker.
func (e *Engine) Exclude(matches func(service, client string, at time.Time) bool) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for name, s := range e.services {
		for i, x := range s.Samples {
			if !x.Ban && matches(name, x.Client, x.At) {
				s.Samples[i].Ban = true
				n++
			}
		}
	}
	if n > 0 {
		e.dirty++
	}
	return n
}
