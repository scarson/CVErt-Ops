// ABOUTME: Prints a one-line-per-request summary of a run log, showing the DBSC headers and the server's notes.
// ABOUTME: Run as `dbsc -summarize runs/<file>.jsonl [-since 22:30:00]`; client-log lines show what the page saw.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

var summaryBase = map[string]bool{
	"time": true, "level": true, "msg": true, "req": true, "resp": true,
	"method": true, "path": true, "query": true, "status": true, "ms": true,
}

// summarize writes a summary of the JSON-lines log at path, skipping lines before since (HH:MM:SS, UTC).
func summarize(path, since string, w io.Writer) error {
	f, err := os.Open(path) //nolint:gosec // path is an operator-supplied log file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	for sc.Scan() {
		var d map[string]any
		if json.Unmarshal(sc.Bytes(), &d) != nil || d["msg"] != "http" {
			continue
		}
		ts, _ := d["time"].(string)
		clock := utcClock(ts)
		if since != "" && clock < since {
			continue
		}
		req, _ := d["req"].(map[string]any)
		resp, _ := d["resp"].(map[string]any)
		if d["path"] == "/client-log" {
			fmt.Fprintf(w, "%s   page: %s\n", clock, strings.TrimSpace(fmt.Sprint(d["client"])))
			continue
		}
		var parts []string
		cookie, _ := req["Cookie"].(string)
		parts = append(parts, fmt.Sprintf("access-cookie-sent=%t", strings.Contains(cookie, accessCookie+"=")))
		for _, h := range []string{"Sec-Secure-Session-Id", "Secure-Session-Skipped", "Sec-Fetch-Site"} {
			if v, ok := req[h]; ok {
				parts = append(parts, fmt.Sprintf("%s=%v", h, v))
			}
		}
		for _, h := range []string{"Secure-Session-Registration", "Secure-Session-Challenge", "Clear-Site-Data", "Set-Cookie"} {
			if v, ok := resp[h]; ok {
				parts = append(parts, fmt.Sprintf("resp %s=%v", h, shorten(fmt.Sprint(v), 120)))
			}
		}
		keys := make([]string, 0, len(d))
		for k := range d {
			if !summaryBase[k] && k != "proof_decode_err" && k != "csrfProtect_would_refuse" && k != "sec_fetch_site" && k != "origin" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			b, _ := json.Marshal(d[k])
			parts = append(parts, k+"="+shorten(string(b), 200))
		}
		fmt.Fprintf(w, "%s %v %v %v %vms  %s\n", clock, d["method"], d["path"], d["status"], d["ms"], strings.Join(parts, "  "))
	}
	return sc.Err()
}

// utcClock returns HH:MM:SS.mmm in UTC from an RFC 3339 timestamp with any offset.
func utcClock(ts string) string {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return ts
	}
	return t.UTC().Format("15:04:05.000")
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
