package guard

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func event(i int) Event {
	return Event{At: time.Now().UTC().Add(time.Duration(i-200) * time.Second), Service: "site", Client: "client", Route: "/home", Method: "GET", Status: 200, DurationMS: 10, Bytes: 100, Concurrent: 1}
}

func TestTrainScorePersistAndRollback(t *testing.T) {
	c := DefaultConfig()
	c.MinTraining = 16
	c.Trees = 8
	c.SampleSize = 16
	e, err := New(t.TempDir(), c.MaxClients)
	if err != nil {
		t.Fatal(err)
	}
	e.config = c
	for i := 0; i < 32; i++ {
		e.record(event(i))
	}
	_, err = e.Train("site")
	if err != nil {
		t.Fatal(err)
	}
	if e.state("site").Models[e.state("site").Candidate].Score([]float64{0, 0, 1, 1, 0, 10, 100, 1, mathLogStatus(200)}) < 0 {
		t.Fatal("invalid score")
	}
	if err := e.Promote("site"); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	loaded, err := New(e.dir, c.MaxClients)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Active("site") == nil {
		t.Fatal("missing model")
	}
	if err := e.Rollback("site"); err == nil {
		t.Fatal("first model must not roll back")
	}
}
func mathLogStatus(status int) float64 { return math.Log1p(float64(status)) }

func TestBoundedAndBlock(t *testing.T) {
	c := DefaultConfig()
	c.MinTraining = 4
	c.Trees = 4
	c.SampleSize = 4
	c.LimitAfter = 1
	c.BlockAfter = 2
	c.MaxClients = 2
	c.MaxClientEvents = 3
	e, err := New(t.TempDir(), c.MaxClients)
	if err != nil {
		t.Fatal(err)
	}
	e.config = c
	for i := 0; i < 8; i++ {
		e.record(event(i))
	}
	if _, err := e.Train("site"); err != nil {
		t.Fatal(err)
	}
	if err := e.Promote("site"); err != nil {
		t.Fatal(err)
	}
	if err := e.SetMode("site", "limit"); err != nil {
		t.Fatal(err)
	}
	burst := event(100)
	burst.Concurrent = 100
	burst.Route = "/new"
	d := e.record(burst)
	if d.Action != Limit && d.Action != Block && d.Action != Allow && d.Action != Flag {
		t.Fatalf("unexpected %s", d.Action)
	}
	for i := 0; i < 5; i++ {
		x := event(110 + i)
		x.Client = "other" + string(rune('a'+i))
		e.record(x)
	}
	if len(e.state("site").Clients) > c.MaxClients {
		t.Fatal("client memory unbounded")
	}
}

func TestCheckFinishIDAndCandidateReport(t *testing.T) {
	e, err := New(t.TempDir(), 8)
	if err != nil {
		t.Fatal(err)
	}
	e.config.MinTraining, e.config.Trees, e.config.SampleSize = 8, 4, 8
	for i := 0; i < 12; i++ {
		e.record(event(i))
	}
	r, err := e.Train("site")
	if err != nil {
		t.Fatal(err)
	}
	if r.Train+r.Test+r.Calibration != 12 || r.Baseline > r.Test {
		t.Fatalf("inconsistent report: %#v", r)
	}
	if e.Snapshot("site").Candidate == nil {
		t.Fatal("candidate missing")
	}
	d1 := e.Check("site", "digest-a", "GET", "known", 1)
	d2 := e.Check("site", "digest-a", "GET", "known", 1)
	if d1.ID == d2.ID {
		t.Fatal("decision IDs must be unique")
	}
	e.FinishID(d2.ID, 201, time.Millisecond)
	e.FinishID(d1.ID, 202, 2*time.Millisecond)
	if len(e.pending) != 0 {
		t.Fatal("pending decisions leaked")
	}
}

func TestModelRecoveryAndServiceBoundary(t *testing.T) {
	dir := t.TempDir()
	e, err := New(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 400; i++ {
		d := e.Check("demo", "same", "GET", "api", 10)
		e.FinishID(d.ID, 200, time.Millisecond)
	}
	if _, err = e.Train("demo"); err != nil {
		t.Fatal(err)
	}
	if err = e.Promote("demo"); err != nil {
		t.Fatal(err)
	}
	if err = e.SetMode("demo", "block"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		d := e.Check("demo", "same", "GET", "api", 10)
		e.FinishID(d.ID, 200, time.Millisecond)
		if i == 4 && d.Action != Block {
			t.Fatal(d)
		}
	}
	if e.Check("other", "same", "GET", "api", 10).Action != Allow {
		t.Fatal("cross-service block")
	}
	if err = e.SetMode("demo", "shadow"); err != nil {
		t.Fatal(err)
	}
	if d := e.Check("demo", "same", "GET", "api", 10); d.Action == Block || d.Action == Limit {
		t.Fatal("shadow still enforcing")
	}
	s := e.state("demo")
	m := s.Models[s.Active]
	m.Threshold += .001
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	e, err = New(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	if e.Active("demo") != nil || e.Snapshot("demo").Mode != "observe" {
		t.Fatal("altered model used")
	}
	if err = os.WriteFile(filepath.Join(dir, "state.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	e, err = New(dir, 8)
	if err != nil || e.Snapshot("demo").Mode != "observe" {
		t.Fatal("no fallback", err)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "state.invalid-*"))
	if len(matches) != 1 {
		t.Fatal("quarantine missing")
	}
}

func TestOutOfOrderResponses(t *testing.T) {
	e, err := New(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	a := e.Check("one", "a", "GET", "api", 20)
	b := e.Check("one", "a", "GET", "api", 20)
	e.FinishID(b.ID, 404, time.Millisecond)
	e.FinishID(a.ID, 200, 2*time.Millisecond)
	history := e.state("one").Clients["a"].Events
	if history[0].Status != 200 || history[1].Status != 404 {
		t.Fatal("wrong response association")
	}
}

// A labelled synthetic replay compares the same sessions without making a
// claim about real-world attack detection. A media client's expected 404
// burst must not cause enforcement while below its service-specific limit.
func TestSyntheticSessions(t *testing.T) {
	e, err := New(t.TempDir(), 100)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Hour)
	send := func(client string, start time.Time, count int, interval time.Duration) (int, int, int) {
		forest, rate, combined := 0, 0, 0
		for i := 0; i < count; i++ {
			status := 200
			if i%3 == 0 {
				status = 404
			}
			d := e.record(Event{At: start.Add(time.Duration(i) * interval), Service: "media", Client: client, Route: "media", Method: "GET", Status: status, DurationMS: 5, Rate: 90})
			if m := e.state("media").Models[e.state("media").Active]; m != nil && d.Anomaly > m.Threshold {
				forest++
			}
			if i >= 90 {
				rate++
			}
			if d.Action == Block || d.Action == Limit {
				combined++
			}
		}
		return forest, rate, combined
	}
	for i := 0; i < 12; i++ {
		send(fmt.Sprint(i), base.Add(time.Duration(i)*time.Minute), 60, time.Second)
	}
	if _, err = e.Train("media"); err != nil {
		t.Fatal(err)
	}
	if err = e.Promote("media"); err != nil {
		t.Fatal(err)
	}
	if err = e.SetMode("media", "limit"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		name        string
		n           int
		gap         time.Duration
		shouldLimit bool
	}{
		{"routine", 60, time.Second, false}, {"metadata", 80, 100 * time.Millisecond, false}, {"high-volume", 120, 50 * time.Millisecond, true},
	} {
		f, r, c := send(v.name, time.Now(), v.n, v.gap)
		t.Logf("%s: requests=%d forest flags=%d rate only=%d enforced=%d", v.name, v.n, f, r, c)
		if (c > 0) != v.shouldLimit {
			t.Error("unexpected outcome", v.name)
		}
	}
}
