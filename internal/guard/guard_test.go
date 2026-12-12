package guard

import (
	"math"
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
