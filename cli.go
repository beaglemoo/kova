package kova

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
)

// Control handles local operator commands. All other arguments pass to Caddy.
func Control(args []string) bool {
	cmd := args[0]
	switch cmd {
	case "status", "models", "replay", "train", "promote", "rollback", "mode", "explain", "feedback":
	default:
		return false
	}
	fail := func(err any) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	addr := os.Getenv("KOVA_CONSOLE")
	if addr == "" {
		addr = "127.0.0.1:9090"
	}
	ap, e := netip.ParseAddrPort(addr)
	if e != nil || !ap.Addr().IsLoopback() {
		fail("KOVA_CONSOLE must be a loopback IP:port")
	}
	method := "POST"
	q := map[string]string{}
	if cmd == "status" || cmd == "models" {
		method = "GET"
		cmd = "state"
	} else {
		if len(args) < 2 {
			fail("expected service name")
		}
		q["service"] = args[1]
		if cmd == "mode" || cmd == "explain" || cmd == "feedback" {
			if len(args) < 3 {
				fail("expected mode or event ID")
			}
			if cmd == "mode" {
				q["mode"] = args[2]
			} else {
				q["id"] = args[2]
			}
			if cmd == "feedback" {
				if len(args) != 4 {
					fail("expected benign or threat")
				}
				q["label"] = args[3]
			}
		}
	}
	b, _ := json.Marshal(q)
	req, e := http.NewRequest(method, "http://"+addr+"/api/"+cmd, bytes.NewReader(b))
	if e != nil {
		fail(e)
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("KOVA_TOKEN"))
	req.Header.Set("Content-Type", "application/json")
	res, e := outbound.Do(req)
	if e != nil {
		fail(e)
	}
	defer res.Body.Close()
	var result map[string]any
	if e = json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&result); e != nil {
		fail(e)
	}
	if res.StatusCode != 200 {
		fail(result["error"])
	}
	delete(result, "events")
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if e = enc.Encode(result); e != nil {
		fail(e)
	}
	return true
}
