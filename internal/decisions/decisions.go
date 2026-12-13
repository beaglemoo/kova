// Package decisions reads optional CrowdSec ban snapshots for training filters.
package decisions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const maxSnapshotBytes = 16 << 20
const maxDecisions = 8192

// Ban is a CrowdSec IP or CIDR ban. Start falls back to the snapshot time when
// CrowdSec omits it. End can be in the past for an alert export.
type Ban struct {
	Network netip.Prefix
	Start   time.Time
	End     time.Time
}

// Fetch reads a JSON snapshot from an absolute local path, or an LAPI URL. A
// local snapshot may be output from `cscli decisions list -o json` or
// `cscli alerts list -o json`. Alerts deliberately retain expired decisions so
// callers can exclude historical poisoned windows. LAPI results are snapshots
// from /v1/decisions/stream?startup=true. The key is sent only as X-Api-Key
// and is never included in returned errors.
func Fetch(ctx context.Context, source, key string) ([]Ban, error) {
	var body []byte
	var reference time.Time
	var err error
	if filepath.IsAbs(source) {
		body, reference, err = readFile(source)
	} else {
		body, reference, err = readLAPI(ctx, source, key)
	}
	if err != nil {
		return nil, err
	}
	return decode(body, reference)
}

func readFile(path string) ([]byte, time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("open CrowdSec snapshot: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("stat CrowdSec snapshot: %w", err)
	}
	b, err := readBounded(f)
	return b, info.ModTime().UTC(), err
}

func readLAPI(ctx context.Context, source, key string) ([]byte, time.Time, error) {
	u, err := url.Parse(source)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, time.Time{}, errors.New("CrowdSec source must be an absolute path or LAPI URL")
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, time.Time{}, errors.New("CrowdSec LAPI requires HTTPS outside loopback")
	}
	if u.User != nil || u.Fragment != "" {
		return nil, time.Time{}, errors.New("invalid CrowdSec LAPI URL")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/decisions/stream"
	q := u.Query()
	q.Set("startup", "true")
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, time.Time{}, errors.New("build CrowdSec request")
	}
	if key != "" {
		req.Header.Set("X-Api-Key", key)
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, time.Time{}, errors.New("CrowdSec LAPI unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("CrowdSec LAPI returned HTTP %d", res.StatusCode)
	}
	b, err := readBounded(res.Body)
	return b, time.Now().UTC(), err
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

func readBounded(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSnapshotBytes+1))
	if err != nil {
		return nil, errors.New("read CrowdSec snapshot")
	}
	if len(b) > maxSnapshotBytes {
		return nil, errors.New("CrowdSec snapshot exceeds size limit")
	}
	return b, nil
}

type rawDecision struct {
	Type      string `json:"type"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Duration  string `json:"duration"`
	Until     string `json:"until"`
	Simulated bool   `json:"simulated"`
}

type rawAlert struct {
	StartAt   string        `json:"start_at"`
	CreatedAt string        `json:"created_at"`
	Decisions []rawDecision `json:"decisions"`
}

// cscli exports may intermingle alerts with and without decisions. Decode
// each row independently. A clean empty stream is a successful refresh.
func decode(body []byte, reference time.Time) ([]Ban, error) {
	var rows []struct {
		rawDecision
		StartAt   string        `json:"start_at"`
		CreatedAt string        `json:"created_at"`
		Decisions []rawDecision `json:"decisions"`
	}
	stream := false
	if err := json.Unmarshal(body, &rows); err != nil {
		var wrapper struct {
			New json.RawMessage `json:"new"`
		}
		if json.Unmarshal(body, &wrapper) != nil || wrapper.New == nil || json.Unmarshal(wrapper.New, &rows) != nil {
			return nil, errors.New("invalid CrowdSec snapshot")
		}
		stream = true
	}
	var out []Ban
	total := 0
	for _, row := range rows {
		if row.Simulated {
			continue
		}
		list := row.Decisions
		if list == nil {
			list = []rawDecision{row.rawDecision}
		} else if stream {
			for i := range list {
				if list[i].Scope == "" {
					list[i].Scope = row.Scope
				}
				if list[i].Type == "" {
					list[i].Type = row.Type
					if list[i].Type == "" {
						list[i].Type = "ban"
					}
				}
			}
		}
		total += len(list)
		if total > maxDecisions {
			return nil, errors.New("too many CrowdSec decisions")
		}
		bans, err := collect(list, reference)
		if err != nil {
			return nil, err
		}
		start := parseTime(row.StartAt)
		if start.IsZero() {
			start = parseTime(row.CreatedAt)
		}
		for _, ban := range bans {
			if !start.IsZero() {
				ban.Start = start
			}
			out = append(out, ban)
		}
	}
	return unique(out), nil
}

func collect(ds []rawDecision, reference time.Time) ([]Ban, error) {
	if len(ds) > maxDecisions {
		return nil, errors.New("CrowdSec snapshot has too many decisions")
	}
	bans := make([]Ban, 0, len(ds))
	for _, d := range ds {
		scope := strings.ToLower(d.Scope)
		if d.Simulated || !strings.EqualFold(d.Type, "ban") || (scope != "ip" && scope != "range") {
			continue
		}
		p, ok := network(d.Value, scope)
		if !ok {
			continue
		}
		end := parseTime(d.Until)
		if end.IsZero() {
			if duration, err := time.ParseDuration(d.Duration); err == nil {
				end = reference.Add(duration)
			}
		}
		if end.IsZero() {
			continue
		}
		bans = append(bans, Ban{Network: p, Start: reference, End: end})
	}
	return bans, nil
}

func network(value, scope string) (netip.Prefix, bool) {
	if scope == "ip" {
		a, err := netip.ParseAddr(value)
		if err != nil {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(value)
	return p.Masked(), err == nil
}

func parseTime(value string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, value); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func unique(in []Ban) []Ban {
	seen := make(map[string]Ban, len(in))
	for _, ban := range in {
		key := ban.Network.String() + "|" + ban.Start.Format(time.RFC3339Nano) + "|" + ban.End.Format(time.RFC3339Nano)
		seen[key] = ban
	}
	out := make([]Ban, 0, len(seen))
	for _, ban := range seen {
		out = append(out, ban)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Network.String() < out[j].Network.String() })
	return out
}
