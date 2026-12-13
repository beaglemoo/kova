package guard

import (
	"fmt"
	"testing"
	"time"
)

func TestIndependentScreen(t *testing.T) {
	now := time.Now()
	var rows []sample
	add := func(client string, offset int, status int, probe bool) {
		rows = append(rows, sample{ID: fmt.Sprint(len(rows)), At: now.Add(time.Duration(offset) * time.Second), Client: client, evidence: evidence{Status: status, Probe: probe}})
	}
	add("one", -301, 200, false)
	add("one", -299, 200, false)
	add("two", 0, 200, false)
	add("one", 0, 404, true)
	add("one", 300, 200, false)
	add("one", 301, 200, false)
	add("busy", 301, 200, false)
	for i := 0; i < 12; i++ {
		add("busy", 302+i, 404, false)
	}
	for i := 0; i < 80; i++ {
		status := 200
		if i%3 == 0 {
			status = 404
		}
		add("media", 320+i, status, false)
	}
	add("other", 400, 0, false)
	add("other", 401, 502, false)
	add("other", 402, 499, false)
	report, reason := screen(rows, nil)
	if report.Excluded != 19 || report.Reasons["probe"] != 3 || report.Reasons["error_burst"] != 13 || report.Reasons["incomplete"] != 3 || reason[0] != "" || reason[2] != "" || reason[5] != "" {
		t.Fatal(report, reason)
	}
	rows[3].Ban = true
	_, reason = screen(rows, map[string]Feedback{"1": "benign", "3": "benign", "2": "threat"})
	if reason[1] != "" || reason[2] != "threat" || reason[3] != "crowdsec" {
		t.Fatal(reason)
	}
}

func TestExclusionsFitCalibrationReplayAndDelayedBan(t *testing.T) {
	dir := t.TempDir()
	e, err := New(dir, 500)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		d := e.CheckRequest("site", fmt.Sprint(i), "GET", "other", 100, i == 10 || i == 370 || i == 460)
		if d.Action != Allow {
			t.Fatal("training filter affected request", d)
		}
		e.FinishID(d.ID, 200, time.Millisecond)
	}
	r, err := e.Train("site")
	if err != nil || r.Train != 359 || r.Calibration != 39 || r.Test != 100 {
		t.Fatal(r, err)
	}
	if e.Exclude(func(service, client string, at time.Time) bool { return client == "5" }) != 1 {
		t.Fatal("missing exclusion")
	}
	if err = e.Promote("site"); err == nil {
		t.Fatal("promoted contaminated candidate")
	}
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	e, err = New(dir, 500)
	if err != nil {
		t.Fatal(err)
	}
	summary := e.Snapshot("site")
	if summary.Training.Excluded != 4 || summary.Training.Reasons["crowdsec"] != 1 {
		t.Fatal(summary)
	}
	r, err = e.Train("site")
	if err != nil || r.Train != 358 || r.Calibration != 39 {
		t.Fatal(r, err)
	}
	if err = e.Promote("site"); err != nil {
		t.Fatal(err)
	}
}

func TestExcludeInsufficientCleanData(t *testing.T) {
	e, err := New(t.TempDir(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 410; i++ {
		d := e.Check("site", "one", "GET", "other", 120)
		e.FinishID(d.ID, 404, time.Millisecond)
	}
	if _, err = e.Train("site"); err == nil {
		t.Fatal("trained on quarantined burst")
	}
	if n := e.Snapshot("site").Training.Excluded; n != 410 {
		t.Fatal(n)
	}
}

func TestMixedSessions(t *testing.T) {
	start := time.Now()
	for _, media := range []bool{false, true} {
		var rows []sample
		for i := 0; i < 100; i++ {
			code := 200
			if i%3 == 0 {
				code = 404
			}
			rows = append(rows, sample{At: start.Add(time.Duration(i) * 500 * time.Millisecond), Client: "one", evidence: evidence{Status: code, Media: media}})
		}
		stats, _ := screen(rows, nil)
		if media && stats.Eligible != 100 || !media && stats.Reasons["error_burst"] != 100 {
			t.Fatal(stats)
		}
	}
}

func TestLateResponseAfterEviction(t *testing.T) {
	e, err := New(t.TempDir(), 3)
	if err != nil {
		t.Fatal(err)
	}
	e.config.MaxEvents = 3
	first := e.Check("demo", "a", "GET", "root", 10)
	for i := 0; i < 5; i++ {
		d := e.Check("demo", "b", "GET", "root", 10)
		e.FinishID(d.ID, 200, time.Second)
	}
	e.FinishID(first.ID, 500, time.Minute)
	s := e.Snapshot("demo")
	if s.Samples != 3 || s.Training.Eligible != 3 {
		t.Fatal(s)
	}
}
