package guard

import "testing"

func TestBoundedAssetBurst(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		asset, probe          bool
		write, errors, minute float64
		limit                 int
		want                  bool
	}{
		{"page load", true, false, 0, 0, 60, 240, false},
		{"over cap", true, false, 0, 0, 61, 240, true},
		{"lower limit", true, false, 0, 0, 31, 30, true},
		{"unknown limit", true, false, 0, 0, 1, 0, true},
		{"other route", false, false, 0, 0, 10, 240, true},
		{"sensitive", true, true, 0, 0, 10, 240, true},
		{"write", true, false, 1, 0, 10, 240, true},
		{"errors", true, false, 0, .1, 10, 240, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := []float64{120, 0, 0, 0, tc.errors, 0, tc.write, 0, tc.minute}
			if rateFlag(v, 66, tc.asset, tc.probe, tc.limit) != tc.want {
				t.Fatal("unexpected rate vote")
			}
			if rateFlag(v, 120, tc.asset, tc.probe, tc.limit) {
				t.Fatal("threshold tie flagged")
			}
		})
	}
}

func TestAssetReplayAndBackfill(t *testing.T) {
	e, err := New(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	s := e.state("site")
	s.Samples = []sample{{ID: "a", evidence: evidence{Status: 200, Media: true}, Vector: []float64{120, 0, 0, 0, 0, 0, 0, 0, 20}, Limit: 240}}
	e.Backfill(map[string]Outcome{"a": {Status: 404, Route: "asset"}})
	if !s.Samples[0].Asset || s.Samples[0].Status != 200 {
		t.Fatal("asset category or original outcome lost")
	}
	m := &Model{Trees: []*node{{Size: 2}}, Features: 9, Samples: 256, Threshold: 1, RateQuantile: 66}
	r := compare(Report{}, s.Samples, m, m)
	if r.Baseline != 1 || r.Combined != 0 || r.Active != 0 {
		t.Fatalf("unexpected replay %+v", r)
	}
	m.Threshold = 0
	r = compare(Report{}, s.Samples, m, m)
	if r.Flagged != 1 || r.Combined != 1 || r.Active != 1 {
		t.Fatal("asset suppressed forest")
	}
}
