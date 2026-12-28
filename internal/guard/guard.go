// Package guard learns bounded, per-service request behaviour.
package guard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type Action string

const (
	Allow Action = "allow"
	Flag  Action = "flag"
	Limit Action = "limit"
	Block Action = "block"
)

// Event intentionally contains aggregates and route categories, not request bodies,
// query strings, cookies, or raw addresses. Client must be a caller-generated keyed digest.
type Event struct {
	Probe      bool
	ID         string
	At         time.Time `json:"at"`
	Service    string    `json:"service"`
	Client     string    `json:"client"`
	Route      string    `json:"route"`
	Method     string    `json:"method"`
	Status     int       `json:"status"`
	DurationMS float64   `json:"duration_ms"`
	Bytes      int64     `json:"bytes"`
	Concurrent int       `json:"concurrent"`
	Rate       int       `json:"rate"`
}

type Config struct {
	MaxClients      int
	MaxEvents       int
	Window          time.Duration
	ShortWindow     time.Duration
	MinTraining     int
	Trees           int
	SampleSize      int
	Quantile        float64
	LimitAfter      int
	BlockAfter      int
	BlockTTL        time.Duration
	MaxClientEvents int
	MaxModelAge     time.Duration
}

func DefaultConfig() Config {
	return Config{MaxClients: 10_000, MaxEvents: 100_000, Window: 5 * time.Minute, ShortWindow: 10 * time.Second, MinTraining: 256, Trees: 64, SampleSize: 256, Quantile: .98, LimitAfter: 2, BlockAfter: 4, BlockTTL: 5 * time.Minute, MaxClientEvents: 512, MaxModelAge: 7 * 24 * time.Hour}
}

func (c Config) normalise() Config {
	d := DefaultConfig()
	if c.MaxClients <= 0 {
		c.MaxClients = d.MaxClients
	}
	if c.MaxEvents <= 0 {
		c.MaxEvents = d.MaxEvents
	}
	if c.Window <= 0 {
		c.Window = d.Window
	}
	if c.ShortWindow <= 0 {
		c.ShortWindow = d.ShortWindow
	}
	if c.MinTraining <= 0 {
		c.MinTraining = d.MinTraining
	}
	if c.Trees <= 0 {
		c.Trees = d.Trees
	}
	if c.SampleSize <= 1 {
		c.SampleSize = d.SampleSize
	}
	if c.Quantile <= 0 || c.Quantile >= 1 {
		c.Quantile = d.Quantile
	}
	if c.LimitAfter <= 0 {
		c.LimitAfter = d.LimitAfter
	}
	if c.BlockAfter <= 0 {
		c.BlockAfter = d.BlockAfter
	}
	if c.BlockTTL <= 0 {
		c.BlockTTL = d.BlockTTL
	}
	if c.MaxClientEvents <= 0 {
		c.MaxClientEvents = d.MaxClientEvents
	}
	if c.MaxModelAge <= 0 {
		c.MaxModelAge = d.MaxModelAge
	}
	return c
}

type Decision struct {
	position      uint64  // process-local sample sequence, zero when no observation was retained
	ID            string  `json:"id"`
	Action        Action  `json:"action"`
	Reason        string  `json:"reason"`
	Score         float64 `json:"score"`
	Version       int     `json:"version"`
	Anomaly       float64 `json:"-"`
	Rate          float64 `json:"-"`
	Corroboration int     `json:"-"`
	Model         string  `json:"-"`
}

type Feedback string

const (
	ConfirmedThreat Feedback = "confirmed_threat"
	FalsePositive   Feedback = "false_positive"
)

// A short burst of static reads can be a single page load. Keep the forest,
// minute cap and error history authoritative. Only soften the short-rate vote.
func rateFlag(v []float64, threshold float64, asset, probe bool, limit int) bool {
	if v[0] <= threshold {
		return false
	}
	return !asset || probe || v[6] != 0 || v[4] != 0 || limit <= 0 || v[8] > float64(min(60, limit))
}

type sample struct {
	evidence
	ID, Client string
	Flagged    bool
	Limit      int
	At         time.Time
	Vector     []float64
}
type clientState struct {
	Events         []Event
	Strikes        int
	BlockedUntil   time.Time
	Seen           time.Time
	Counts         [60]int
	Last           int64
	Minute, Active int
}
type serviceState struct {
	sequence        uint64
	Clients         map[string]*clientState `json:"-"`
	Samples         []sample
	Models          map[string]*Model
	Active          string
	Candidate       string
	Previous        string
	Feedback        map[string]Feedback
	Mode            string
	Version         int
	CandidateReport *Report
}

type pending struct {
	Event    Event
	Decision Decision
}
type Engine struct {
	mu       sync.Mutex
	config   Config
	services map[string]*serviceState
	dir      string
	pending  map[string]pending
	disk     sync.Mutex
	dirty    uint64
}

// New opens a local guard state directory. Client values passed to Check must be
// keyed digests. Kova deliberately does not accept raw IP addresses here.
func New(dir string, maxClients int) (*Engine, error) {
	if dir == "" {
		return nil, errors.New("state directory is required")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	c := DefaultConfig()
	if maxClients > 0 {
		c.MaxClients = maxClients
	}
	e := &Engine{config: c.normalise(), services: make(map[string]*serviceState), dir: dir, pending: make(map[string]pending)}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err == nil {
		if err := e.load(); err != nil {
			if errors.Is(err, os.ErrPermission) {
				return nil, err
			}
			quarantine := filepath.Join(dir, "state.invalid-"+decisionID())
			if failure := os.Rename(filepath.Join(dir, "state.json"), quarantine); failure != nil {
				return nil, failure
			}
			log.Printf("Kova quarantined unreadable model state, starting in observe mode: %v", err)
			e.services = map[string]*serviceState{}
		}
	}
	return e, nil
}

func (e *Engine) state(service string) *serviceState {
	s := e.services[service]
	if s == nil {
		s = &serviceState{Clients: make(map[string]*clientState), Models: make(map[string]*Model), Feedback: make(map[string]Feedback), Mode: "observe"}
		e.services[service] = s
	}
	return s
}

func (e *Engine) record(event Event) Decision {
	e.mu.Lock()
	defer e.mu.Unlock()
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	if event.Service == "" || event.Client == "" {
		return Decision{Action: Allow, Reason: "service and client are required"}
	}
	s := e.state(event.Service)
	c := s.Clients[event.Client]
	if c == nil {
		if len(s.Clients) >= e.config.MaxClients {
			e.evictClient(s)
		}
		c = &clientState{}
		s.Clients[event.Client] = c
	}
	e.pruneClient(c, event.At)
	now := event.At.Unix()
	if now-c.Last >= 60 {
		c.Counts = [60]int{}
		c.Minute = 0
		c.Strikes = 0
	} else {
		for j := c.Last + 1; j <= now; j++ {
			c.Minute -= c.Counts[j%60]
			c.Counts[j%60] = 0
		}
	}
	c.Last = now
	c.Counts[now%60]++
	c.Minute++
	c.Seen = event.At
	if event.ID != "" {
		event.Concurrent = c.Active
		c.Active++
	}
	m := s.Models[s.Active]
	usable := m != nil && event.At.Sub(m.Created) <= e.config.MaxModelAge && s.Mode != "observe"
	if usable && s.Mode == "block" && event.At.Before(c.BlockedUntil) {
		return Decision{Action: Block, Reason: "temporary service-scoped block", Version: s.Version}
	}
	v := features(c.Events, event, e.config)
	v[8] = float64(c.Minute)
	d := Decision{Action: Allow, Reason: "collecting baseline", Rate: float64(c.Minute), Version: s.Version}
	if usable {
		d.Anomaly = m.Score(v)
		d.Score = math.Round(d.Anomaly*10000) / 100
		d.Model = m.ID
		d.Reason = "within learned baseline"
		if d.Anomaly > m.Threshold || rateFlag(v, m.RateQuantile, event.Route == "asset", event.Probe, event.Rate) {
			d.Action = Flag
			d.Reason = fmt.Sprintf("score %.2f vs %.2f, short rate %.0f vs %.0f rpm, minute count %d vs %d", d.Score, m.Threshold*100, v[0], m.RateQuantile, c.Minute, event.Rate)
			if event.Rate > 0 && c.Minute > event.Rate {
				c.Strikes++
			} else {
				c.Strikes = 0
			}
			d.Corroboration = c.Strikes
			if (s.Mode == "limit" || s.Mode == "block") && c.Strikes >= e.config.LimitAfter {
				d.Action = Limit
			}
			if s.Mode == "block" && c.Strikes >= e.config.BlockAfter {
				c.BlockedUntil = event.At.Add(e.config.BlockTTL)
				d.Action = Block
			}
		} else {
			c.Strikes = 0
		}
	}
	c.Events = append(c.Events, event)
	c.Seen = event.At
	trimEvents(&c.Events, e.config.MaxClientEvents)
	s.sequence++
	d.position = s.sequence
	s.Samples = append(s.Samples, sample{evidence: evidence{Status: event.Status, Asset: event.Route == "asset", Probe: event.Probe, Media: event.Route == "media" || event.Route == "asset"}, ID: event.ID, Client: event.Client, At: event.At, Vector: v, Flagged: d.Action != Allow, Limit: event.Rate})
	trimSamples(&s.Samples, e.config.MaxEvents)
	e.dirty++

	return d
}

// Check makes a non-blocking decision before proxying. Finish records the outcome.
func (e *Engine) Check(service, client, method, route string, rate int) Decision {
	return e.CheckRequest(service, client, method, route, rate, false)
}
func (e *Engine) CheckRequest(service, client, method, route string, rate int, probe bool) Decision {
	id := decisionID()
	event := Event{ID: id, Probe: probe, Service: service, Client: client, Method: method, Route: route, Rate: max(rate, 0)}
	d := e.record(event)
	d.ID = id
	e.mu.Lock()
	e.pending[id] = pending{Event: event, Decision: d}
	e.mu.Unlock()
	return d
}

// Finish completes the most recent outstanding check for a client. Status and
// duration are recorded for future decisions only.
func (e *Engine) Finish(service, client string, status int, duration time.Duration) {
	e.mu.Lock()
	var id string
	for key, value := range e.pending {
		if value.Event.Service == service && value.Event.Client == client {
			id = key
		}
	}
	value, ok := e.pending[id]
	if ok {
		delete(e.pending, id)
	}
	e.mu.Unlock()
	if !ok {
		return
	}
	e.finish(value, status, duration)
}

// FinishID safely associates concurrent responses with their Check decision.
func (e *Engine) FinishID(id string, status int, duration time.Duration) {
	e.mu.Lock()
	value, ok := e.pending[id]
	if ok {
		delete(e.pending, id)
	}
	e.mu.Unlock()
	if !ok {
		return
	}
	e.finish(value, status, duration)
}

func (e *Engine) finish(value pending, status int, duration time.Duration) {
	value.Event.Status, value.Event.DurationMS = status, float64(duration)/float64(time.Millisecond)
	e.mu.Lock()
	s := e.state(value.Event.Service)
	// Retention removes a prefix, so an in-flight request keeps its position
	// relative to the end even if it returns after other requests complete.
	if pos := value.Decision.position; pos > 0 && s.sequence-pos < uint64(len(s.Samples)) {
		i := len(s.Samples) - 1 - int(s.sequence-pos)
		if s.Samples[i].ID == value.Event.ID {
			s.Samples[i].Status = status
			e.dirty++
		}
	}
	if c := s.Clients[value.Event.Client]; c != nil {
		if c.Active > 0 {
			c.Active--
		}
		for i := len(c.Events) - 1; i >= 0; i-- {
			if c.Events[i].ID == value.Event.ID {
				c.Events[i].Status = status
				c.Events[i].DurationMS = value.Event.DurationMS
				break
			}
		}
	}
	e.mu.Unlock()
}

func (e *Engine) pruneClient(c *clientState, now time.Time) {
	cut := now.Add(-e.config.Window)
	i := sort.Search(len(c.Events), func(i int) bool { return !c.Events[i].At.Before(cut) })
	if i > 0 {
		c.Events = append([]Event(nil), c.Events[i:]...)
	}
}
func (e *Engine) evictClient(s *serviceState) {
	var key string
	var oldest time.Time
	for k, c := range s.Clients {
		if oldest.IsZero() || c.Seen.Before(oldest) {
			key, oldest = k, c.Seen
		}
	}
	delete(s.Clients, key)
}

func (e *Engine) Rollback(service string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.state(service)
	if !validModel(s.Models[s.Previous], e.config, time.Now()) {
		return errors.New("no previous model")
	}
	s.Active, s.Previous = s.Previous, s.Active
	s.Version++
	reset(s, "shadow")
	e.dirty++
	return nil
}
func (e *Engine) Active(service string) *Model {
	e.mu.Lock()
	defer e.mu.Unlock()
	return cloneModel(e.state(service).Models[e.state(service).Active])
}
func (e *Engine) Feedback(id, label string) error {
	if label != "benign" && label != "threat" {
		return errors.New("unknown feedback")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.services {
		for i := len(s.Samples) - 1; i >= 0; i-- {
			if s.Samples[i].ID == id {
				s.Feedback[id] = Feedback(label)
				e.dirty++
				return nil
			}
		}
	}
	// The review label can still be stored in SQLite after the training window expires.
	return nil
}

type Report struct {
	Signature   string    `json:"signature,omitempty"`
	Prefix      int       `json:"prefix,omitempty"`
	Active      int       `json:"active"`
	Combined    int       `json:"combined"`
	Since       time.Time `json:"since"`
	Calibration int       `json:"calibration"`
	Version     int       `json:"version"`
	Train       int       `json:"train"`
	Test        int       `json:"test"`
	Flagged     int       `json:"flagged"`
	Baseline    int       `json:"baseline"`
	Rate        int       `json:"rate"`
}
type Summary struct {
	Training  Eligibility `json:"training"`
	Mode      string      `json:"mode"`
	Version   int         `json:"version"`
	Samples   int         `json:"samples"`
	Clients   int         `json:"clients"`
	Candidate *Report     `json:"candidate"`
	Previous  bool        `json:"previous"`
}

func (e *Engine) Train(service string) (Report, error) {
	e.mu.Lock()
	s := e.state(service)
	samples, labels := s.copyInputs()
	config, version := e.config, s.Version
	active := s.Models[s.Active]
	e.mu.Unlock()
	cut := len(samples) * 8 / 10
	trainCount := cut * 9 / 10
	data := make([][]float64, 0, trainCount)
	var rates []float64
	counts := map[string]int{}
	_, reasons := screen(samples, labels)
	for i, x := range samples[:trainCount] {
		if reasons[i] != "" || counts[x.Client] >= 2048 {
			continue
		}
		counts[x.Client]++
		data = append(data, x.Vector)
		rates = append(rates, x.Vector[0])
	}
	if len(data) < config.MinTraining {
		return Report{}, errors.New("insufficient eligible training samples (need 256 in the first 72% of observations)")
	}
	m := newModel(data, rates, config)
	var scores []float64
	for i, x := range samples[trainCount:cut] {
		if reasons[trainCount+i] == "" {
			scores = append(scores, m.Score(x.Vector))
		}
	}
	if len(scores) > 0 {
		sort.Float64s(scores)
		m.Threshold = quantile(scores, config.Quantile)
	}
	m.ID = modelID(m)
	r := compare(Report{Signature: signature(samples, reasons, cut), Prefix: cut, Version: version + 1, Train: len(data), Calibration: len(scores), Since: samples[cut].At}, samples[cut:], m, active)
	e.mu.Lock()
	defer e.mu.Unlock()
	s = e.state(service)
	if !validModel(m, config, time.Now().UTC()) {
		return Report{}, errors.New("invalid candidate model")
	}
	if s.Version != version {
		return Report{}, errors.New("active model changed during training")
	}
	s.Candidate, s.Models[m.ID] = m.ID, m
	for key := range s.Models {
		if key != s.Previous && key != s.Active && key != s.Candidate {
			delete(s.Models, key)
		}
	}
	s.CandidateReport = &r
	e.dirty++
	return r, nil
}
func (e *Engine) Promote(service string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.state(service)
	if !validModel(s.Models[s.Candidate], e.config, time.Now()) {
		return errors.New("no candidate model")
	}
	r := s.CandidateReport
	if r == nil || r.Signature == "" || r.Prefix <= 0 || r.Prefix > len(s.Samples) {
		return errors.New("retrain candidate with current exclusions")
	}
	_, reasons := screen(s.Samples, s.Feedback)
	if signature(s.Samples, reasons, r.Prefix) != r.Signature {
		return errors.New("training eligibility changed, retrain before promotion")
	}
	s.Previous = s.Active
	s.Active = s.Candidate
	s.Candidate = ""
	reset(s, "shadow")
	s.Version++
	e.dirty++
	return nil
}
func (e *Engine) SetMode(service, mode string) error {
	if mode != "observe" && mode != "shadow" && mode != "limit" && mode != "block" {
		return errors.New("unknown mode")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.state(service)
	if mode != "observe" && !validModel(s.Models[s.Active], e.config, time.Now()) {
		return errors.New("promote a model first")
	}
	reset(s, mode)
	e.dirty++
	return nil
}
func reset(s *serviceState, mode string) {
	s.Mode = mode
	for _, c := range s.Clients {
		c.BlockedUntil = time.Time{}
		c.Strikes = 0
	}
}
func (e *Engine) Snapshot(service string) Summary {
	return e.SnapshotWithReasons(service, nil)
}

// SnapshotWithReasons fills only requested event IDs to avoid retaining a
// separate index of the entire history for the management console.
func (e *Engine) SnapshotWithReasons(service string, requested map[string]string) Summary {
	e.mu.Lock()
	s := e.state(service)
	result := Summary{Mode: s.Mode, Version: s.Version, Samples: len(s.Samples), Clients: len(s.Clients), Previous: s.Previous != ""}
	if s.Candidate != "" {
		result.Candidate = s.CandidateReport
	}
	samples, labels := s.copyInputs()
	e.mu.Unlock()
	stats, reasons := screen(samples, labels)
	result.Training = stats
	if len(requested) > 0 {
		for i, x := range samples {
			if _, ok := requested[x.ID]; ok {
				requested[x.ID] = reasons[i]
			}
		}
	}
	return result
}
func (e *Engine) Close() error { return e.Save() }

type persisted struct {
	Services map[string]*serviceState `json:"services"`
}

func (e *Engine) Save() error {
	e.disk.Lock()
	defer e.disk.Unlock()
	e.mu.Lock()
	dirty := e.dirty > 0
	e.dirty = 0
	p := persisted{Services: map[string]*serviceState{}}
	now := time.Now()
	for name, s := range e.services {
		for key, c := range s.Clients {
			if c.Active == 0 && now.Sub(c.Seen) > e.config.Window && !now.Before(c.BlockedUntil) {
				delete(s.Clients, key)
			}
		}
		n := 0
		for n < len(s.Samples) && now.Sub(s.Samples[n].At) > 7*24*time.Hour {
			n++
		}
		if n > 0 {
			dirty = true
			s.Samples = append([]sample(nil), s.Samples[n:]...)
		}
		if m := s.Models[s.Active]; m != nil && now.Sub(m.Created) > e.config.MaxModelAge {
			reset(s, "observe")
			s.Active = ""
			dirty = true
			log.Printf("Kova model expired for %s", name)
		}
		clone := *s
		clone.Clients = nil
		clone.Samples = append([]sample(nil), s.Samples...)
		clone.Models = map[string]*Model{}
		for k, v := range s.Models {
			clone.Models[k] = v
		}
		clone.Feedback = map[string]Feedback{}
		for _, x := range clone.Samples {
			if v := s.Feedback[x.ID]; v != "" {
				clone.Feedback[x.ID] = v
			}
		}
		p.Services[name] = &clone
		if len(s.Feedback) > len(clone.Feedback) {
			s.Feedback = map[string]Feedback{}
			for id, v := range clone.Feedback {
				s.Feedback[id] = v
			}
		}
	}
	e.mu.Unlock()
	if !dirty {
		return nil
	}
	b, err := json.Marshal(p)
	if err == nil {
		err = writeState(e.dir, b)
	}
	if err != nil {
		e.mu.Lock()
		e.dirty++
		e.mu.Unlock()
	}
	return err
}
func writeState(dir string, b []byte) error {
	path := filepath.Join(dir, "state.json")
	tmp, err := os.CreateTemp(dir, "state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return nil
}
func (e *Engine) load() error {
	b, err := os.ReadFile(filepath.Join(e.dir, "state.json"))
	if err != nil {
		return err
	}
	var p persisted
	if err = json.Unmarshal(b, &p); err != nil {
		return err
	}
	if p.Services == nil {
		return errors.New("empty state")
	}

	e.services = p.Services
	for _, s := range e.services {
		if s == nil || s.Models == nil || s.Feedback == nil {
			return errors.New("invalid persisted state")
		}
		s.Clients = map[string]*clientState{}
		for _, x := range s.Samples {
			if len(x.Vector) != 9 {
				return errors.New("invalid sample schema")
			}
		}
		for id, model := range s.Models {
			if !validModel(model, e.config, time.Now().UTC()) || id != modelID(model) {
				delete(s.Models, id)
				if s.Active == id {
					s.Active = ""
					reset(s, "observe")
				}
				if s.Candidate == id {
					s.Candidate = ""
					s.CandidateReport = nil
				}
			}
		}
	}
	return nil
}

func trimEvents(values *[]Event, limit int) {
	if len(*values) <= limit {
		return
	}
	drop := max(1, limit/8)
	if drop > len(*values) {
		drop = len(*values)
	}
	copy(*values, (*values)[drop:])
	*values = (*values)[:len(*values)-drop]
}
func trimSamples(values *[]sample, limit int) {
	if len(*values) <= limit {
		return
	}
	drop := max(1, limit/8)
	if drop > len(*values) {
		drop = len(*values)
	}
	copy(*values, (*values)[drop:])
	*values = (*values)[:len(*values)-drop]
}
func decisionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err == nil {
		return hex.EncodeToString(b)
	}
	sum := sha256.Sum256([]byte(time.Now().UTC().String()))
	return hex.EncodeToString(sum[:16])
}
func validModel(m *Model, c Config, now time.Time) bool {
	if m == nil || len(m.Trees) == 0 || m.Samples <= 1 || m.Features != 9 || m.Created.IsZero() || now.Sub(m.Created) > c.MaxModelAge {
		return false
	}
	for _, tree := range m.Trees {
		if !validNode(tree, m.Features) {
			return false
		}
	}
	return true
}
func validNode(n *node, features int) bool {
	if n == nil || n.Size < 1 {
		return false
	}
	if n.Left == nil || n.Right == nil {
		return n.Left == nil && n.Right == nil
	}
	return n.Feature >= 0 && n.Feature < features && !math.IsNaN(n.Split) && !math.IsInf(n.Split, 0) && validNode(n.Left, features) && validNode(n.Right, features)
}

func features(history []Event, event Event, config Config) []float64 {
	short, all := 0, len(history)
	routes, methods := map[string]bool{}, map[string]bool{}
	errors := 0
	var duration float64
	for _, x := range history {
		if !x.At.Before(event.At.Add(-config.ShortWindow)) {
			short++
		}
		routes[x.Route] = true
		methods[x.Method] = true
		if x.Status >= 400 && x.Status < 500 {
			errors++
		}
		duration += x.DurationMS

	}
	den := float64(max(all, 1))
	rate := float64(short) / config.ShortWindow.Seconds() * 60
	return []float64{rate, float64(all) / config.Window.Seconds(), float64(len(routes)), float64(len(methods)), float64(errors) / den, duration / den, boolNumber(event.Method != "GET" && event.Method != "HEAD"), float64(event.Concurrent), 0}
}
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

type node struct {
	Feature int     `json:"feature"`
	Split   float64 `json:"split"`
	Size    int     `json:"size"`
	Left    *node   `json:"left,omitempty"`
	Right   *node   `json:"right,omitempty"`
}
type Model struct {
	ID           string    `json:"id"`
	Trees        []*node   `json:"trees"`
	Threshold    float64   `json:"threshold"`
	RateQuantile float64   `json:"rate_quantile"`
	Samples      int       `json:"samples"`
	Features     int       `json:"features"`
	Created      time.Time `json:"created"`
}

func newModel(data [][]float64, rates []float64, c Config) *Model {
	rng := uint64(0x9e3779b97f4a7c15)
	next := func() uint64 { rng ^= rng << 7; rng ^= rng >> 9; return rng }
	trees := make([]*node, c.Trees)
	paths := make([]float64, len(data))
	height := int(math.Ceil(math.Log2(float64(c.SampleSize))))
	for i := range trees {
		chosen := make([][]float64, 0, min(c.SampleSize, len(data)))
		for len(chosen) < cap(chosen) {
			chosen = append(chosen, data[int(next()%uint64(len(data)))])
		}
		trees[i] = build(chosen, 0, height, next)
		for j, x := range data {
			paths[j] += path(trees[i], x, 0)
		}
	}
	scores := make([]float64, len(data))
	for i := range scores {
		scores[i] = math.Pow(2, -(paths[i]/float64(c.Trees))/cFactor(c.SampleSize))
	}
	sort.Float64s(scores)
	sort.Float64s(rates)
	return &Model{Trees: trees, Threshold: quantile(scores, c.Quantile), RateQuantile: quantile(rates, c.Quantile), Samples: len(data), Features: len(data[0]), Created: time.Now().UTC()}
}
func build(data [][]float64, depth, maxDepth int, next func() uint64) *node {
	n := &node{Size: len(data)}
	if len(data) <= 1 || depth >= maxDepth {
		return n
	}
	f := -1
	start := int(next() % uint64(len(data[0])))
	for j := range data[0] {
		k := (j + start) % len(data[0])
		for _, row := range data[1:] {
			if row[k] != data[0][k] {
				f = k
				break
			}
		}
		if f != -1 {
			break
		}
	}
	if f < 0 {
		return n
	}
	lo, hi := data[0][f], data[0][f]
	for _, x := range data {
		if x[f] < lo {
			lo = x[f]
		}
		if x[f] > hi {
			hi = x[f]
		}
	}
	if lo == hi {
		return n
	}
	split := lo + (hi-lo)*float64(next()%1_000_000)/1_000_000
	left, right := make([][]float64, 0, len(data)), make([][]float64, 0, len(data))
	for _, x := range data {
		if x[f] < split {
			left = append(left, x)
		} else {
			right = append(right, x)
		}
	}
	if len(left) == 0 || len(right) == 0 {
		return n
	}
	n.Feature, n.Split = f, split
	n.Left = build(left, depth+1, maxDepth, next)
	n.Right = build(right, depth+1, maxDepth, next)
	return n
}
func path(n *node, x []float64, d int) float64 {
	if n.Left == nil || n.Right == nil {
		return float64(d) + cFactor(n.Size)
	}
	if x[n.Feature] < n.Split {
		return path(n.Left, x, d+1)
	}
	return path(n.Right, x, d+1)
}
func cFactor(n int) float64 {
	if n <= 1 {
		return 0
	}
	h := 0.5772156649 + math.Log(float64(n-1))
	return 2*h - 2*float64(n-1)/float64(n)
}
func quantile(x []float64, q float64) float64 {
	if len(x) == 0 {
		return 0
	}
	i := int(math.Ceil(q*float64(len(x)))) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(x) {
		i = len(x) - 1
	}
	return x[i]
}
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func (m *Model) Score(v []float64) float64 {
	if m == nil || len(m.Trees) == 0 || len(v) != m.Features {
		return 0
	}
	var p float64
	for _, t := range m.Trees {
		p += path(t, v, 0)
	}
	return math.Pow(2, -(p/float64(len(m.Trees)))/cFactor(m.Samples))
}
func cloneModel(m *Model) *Model {
	if m == nil {
		return nil
	}
	b, _ := json.Marshal(m)
	var n Model
	_ = json.Unmarshal(b, &n)
	return &n
}

func boolNumber(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func modelID(m *Model) string {
	copy := *m
	copy.ID = ""
	data, _ := json.Marshal(copy)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func compare(r Report, test []sample, m, active *Model) Report {
	r.Test = len(test)
	r.Flagged = 0
	r.Baseline = 0
	r.Rate = 0
	r.Active = 0
	r.Combined = 0
	for _, x := range test {
		flag := m.Score(x.Vector) > m.Threshold
		if flag {
			r.Flagged++
		}
		if x.Vector[0] > m.RateQuantile {
			r.Baseline++
		}
		if flag || rateFlag(x.Vector, m.RateQuantile, x.Asset, x.Probe, x.Limit) {
			r.Combined++
		}
		if x.Limit > 0 && x.Vector[8] > float64(x.Limit) {
			r.Rate++
		}
		if active != nil && (active.Score(x.Vector) > active.Threshold || rateFlag(x.Vector, active.RateQuantile, x.Asset, x.Probe, x.Limit)) {
			r.Active++
		}
	}
	return r
}
func (e *Engine) Replay(service string) (Report, error) {
	e.mu.Lock()
	s := e.state(service)
	m, active := s.Models[s.Candidate], s.Models[s.Active]
	if m == nil || s.CandidateReport == nil {
		e.mu.Unlock()
		return Report{}, errors.New("train a candidate first")
	}
	report := *s.CandidateReport
	var samples []sample
	for _, x := range s.Samples {
		if !x.At.Before(report.Since) {
			samples = append(samples, x)
		}
	}
	e.mu.Unlock()
	report = compare(report, samples, m, active)
	e.mu.Lock()
	defer e.mu.Unlock()
	if s.Models[s.Candidate] != m || s.Models[s.Active] != active {
		return Report{}, errors.New("model changed during replay")
	}
	s.CandidateReport = &report
	e.dirty++
	return report, nil
}
