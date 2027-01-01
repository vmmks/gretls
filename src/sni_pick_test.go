package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeScan installs a deterministic scanner: RTT = host length, google/github fail.
func fakeScan(t *testing.T) []scanResult {
	t.Helper()
	old := scanDial
	t.Cleanup(func() { scanDial = old })
	scanDial = func(ctx context.Context, host string) (time.Duration, error) {
		if strings.Contains(host, "google") || strings.Contains(host, "github") {
			return 0, errors.New("blocked")
		}
		return time.Duration(len(host)) * time.Millisecond, nil
	}
	return scanSNIs(context.Background(), sniCandidates)
}

func TestParseCodeSelection(t *testing.T) {
	res := fakeScan(t)
	// order is the operator's, duplicates collapse, separators are flexible
	got, err := parseCodeSelection("3, 1 3;5", res, 6)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{res[2].host, res[0].host, res[4].host}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v want %v", got, want)
	}
	// range + extra code
	got, err = parseCodeSelection("1-3 8", res, 6)
	if err != nil || len(got) != 4 || got[3] != res[7].host {
		t.Fatalf("range: %v %v", got, err)
	}
	// Persian digits and Arabic comma
	got, err = parseCodeSelection("۲،۵", res, 6)
	if err != nil || len(got) != 2 || got[0] != res[1].host || got[1] != res[4].host {
		t.Fatalf("persian digits: %v %v", got, err)
	}
	// auto / all
	auto, err := parseCodeSelection("auto", res, 6)
	if err != nil || len(auto) != 6 {
		t.Fatalf("auto: %v %v", auto, err)
	}
	all, err := parseCodeSelection("all", res, 6)
	if err != nil || len(all) != len(sniCandidates)-4 { // 2 google + 2 github fail
		t.Fatalf("all: %d %v", len(all), err)
	}
	// cancel
	if _, err := parseCodeSelection("q", res, 6); !errors.Is(err, errPickCancelled) {
		t.Fatalf("q: %v", err)
	}
	// rejects: failed code, out of range, single, garbage, empty
	failedCode := 0
	for i, r := range res {
		if r.err != nil {
			failedCode = i + 1
			break
		}
	}
	for _, in := range []string{
		"1 " + itoa(failedCode), "1 999", "0 1", "3", "3 3", "abc", "", "1-", "1-x",
	} {
		if _, err := parseCodeSelection(in, res, 6); err == nil {
			t.Fatalf("input %q should be rejected", in)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

func TestSNIModeEncodeParse(t *testing.T) {
	st := &sniState{hours: 4, mode: "manual", tz: "Asia/Tehran", list: []string{"a.com", "b.com", "a.com"}}
	back := parseSNIData(st.encode())
	if back.modeOrAuto() != "manual" || len(back.list) != 2 {
		t.Fatalf("roundtrip: %+v", back)
	}
	// old files without a mode line are auto
	old := parseSNIData("hours=4\ntz=Asia/Tehran\na.com\nb.com\n")
	if old.modeOrAuto() != "auto" {
		t.Fatalf("old file mode: %q", old.mode)
	}
	if old.equal(back) {
		t.Fatal("auto and manual lists must not compare equal")
	}
}

func TestManualListSurvivesDailyRescan(t *testing.T) {
	fakeScan(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "1.sni")
	manual := &sniState{hours: 4, mode: "manual", tz: "Asia/Tehran", list: []string{"www.apple.com", "www.bing.com"}}
	if err := os.WriteFile(file, []byte(manual.encode()), 0600); err != nil {
		t.Fatal(err)
	}
	c := &config{ID: "1", Mode: "client", SNIScan: true, SNIHours: 4, SNITZ: "Asia/Tehran", SNIFile: file, MTU: 1500, PSK: "x"}
	tn := newTunnel(c, "h")
	tn.loadSNIFile()
	tn.scanOnce() // the daily rescan must not touch a manual list
	data, _ := os.ReadFile(file)
	if string(data) != manual.encode() {
		t.Fatalf("manual file overwritten:\n%s", data)
	}
	if got := tn.sni.Load(); got.modeOrAuto() != "manual" || len(got.list) != 2 {
		t.Fatalf("manual state lost: %+v", got)
	}
}

func TestScanPickInteractive(t *testing.T) {
	res := fakeScan(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "1.sni")
	var out bytes.Buffer
	// first a bad code (re-prompt), then codes 3 1, then confirm with Enter
	rc := scanCLIMode(6, file, 4, "Asia/Tehran", "pick", strings.NewReader("999\n3 1\n\n"), &out)
	if rc != 0 {
		t.Fatalf("rc=%d out:\n%s", rc, out.String())
	}
	if !strings.Contains(out.String(), "Code  Ping/TLS  SNI") {
		t.Fatalf("coded table missing:\n%s", out.String())
	}
	data, _ := os.ReadFile(file)
	st := parseSNIData(string(data))
	want := []string{res[2].host, res[0].host}
	if st.modeOrAuto() != "manual" || strings.Join(st.list, ",") != strings.Join(want, ",") {
		t.Fatalf("saved %+v want manual %v", st, want)
	}
	// cancelling leaves the file byte-identical
	before := string(data)
	rc = scanCLIMode(6, file, 4, "Asia/Tehran", "pick", strings.NewReader("q\n"), &bytes.Buffer{})
	if rc != 2 {
		t.Fatalf("cancel rc=%d", rc)
	}
	data, _ = os.ReadFile(file)
	if string(data) != before {
		t.Fatal("cancel changed the file")
	}
}

func TestScanReplaceOneInteractive(t *testing.T) {
	res := fakeScan(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "1.sni")
	current := []string{res[0].host, res[1].host, res[2].host}
	st := &sniState{hours: 4, mode: "auto", tz: "Asia/Tehran", list: current}
	if err := os.WriteFile(file, []byte(st.encode()), 0600); err != nil {
		t.Fatal(err)
	}
	// replace slot 2 with scan code 5; first try a duplicate code (1), re-prompt
	var out bytes.Buffer
	rc := scanCLIMode(6, file, 4, "Asia/Tehran", "replace-one",
		strings.NewReader("2\n1\n5\ny\n"), &out)
	if rc != 0 {
		t.Fatalf("rc=%d out:\n%s", rc, out.String())
	}
	data, _ := os.ReadFile(file)
	got := parseSNIData(string(data))
	want := []string{res[0].host, res[4].host, res[2].host}
	if got.modeOrAuto() != "manual" || strings.Join(got.list, ",") != strings.Join(want, ",") {
		t.Fatalf("saved %+v want manual %v", got, want)
	}
	// EOF at the slot prompt cancels with no change
	before := string(data)
	rc = scanCLIMode(6, file, 4, "Asia/Tehran", "replace-one", strings.NewReader(""), &bytes.Buffer{})
	if rc != 2 {
		t.Fatalf("eof rc=%d", rc)
	}
	data, _ = os.ReadFile(file)
	if string(data) != before {
		t.Fatal("EOF cancel changed the file")
	}
}

func TestSNIControlMsgCarriesMode(t *testing.T) {
	c := &config{ID: "1", Mode: "server", MTU: 1500, PSK: "x"}
	tn := newTunnel(c, "h")
	tn.sni.Store(&sniState{hours: 4, mode: "manual", tz: "Asia/Tehran", list: []string{"a.com", "b.com"}})
	msg := tn.sniControlMsg()
	if !strings.HasSuffix(msg, " manual") {
		t.Fatalf("control msg: %q", msg)
	}
	// a foreign client receiving it keeps the manual mode for display
	cc := &config{ID: "1", Mode: "client", MTU: 1500, PSK: "x"}
	client := newTunnel(cc, "h")
	client.handleControl(nil, msg)
	got := client.sni.Load()
	if got == nil || got.modeOrAuto() != "manual" || len(got.list) != 2 {
		t.Fatalf("client state: %+v", got)
	}
}
