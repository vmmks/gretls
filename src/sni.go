package main

// SNI rotation.
//
// Only the dialing side puts an SNI on the wire (TLS ClientHello); certificates are
// encrypted in TLS 1.3 and the client pins the server certificate by fingerprint, so the
// listening side accepts any SNI. Rotating is therefore done by the client alone:
// active SNI = list[ (unix time / (hours * 1h)) mod len(list) ], and when it changes all
// links are renewed make-before-break (staggered) with the new SNI - no gap in traffic.
//
// The Iran side scans which popular domains work from Iran (real TLS handshake with
// certificate validation, so filtered/hijacked domains fail). In auto mode it keeps
// the fastest N and rescans every 24h. In manual mode the scan result is shown as a
// numbered list (code + handshake ms) and the operator picks the domains and their
// order by code; a manual list is never overwritten by the daily rescan. If the Iran
// side is the listener (reverse mode) it pushes the list to the foreign client over
// the tunnel as a control frame: "SNIROT <hours> <a,b,c> <tz> <mode>".

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/tls"
	_ "time/tzdata" // timezone database built in, slots do not depend on the system timezone
)

const defaultSNITZ = "Asia/Tehran"

type sniState struct {
	hours int
	list  []string
	tz    string // slots start at local midnight in this timezone: 00-04, 04-08, ...
	mode  string // "auto" (daily rescan may replace the list) or "manual" (operator-picked, never overwritten)
}

// modeOrAuto normalizes the mode: old rotation files have no mode line and are auto.
func (st *sniState) modeOrAuto() string {
	if st != nil && st.mode == "manual" {
		return "manual"
	}
	return "auto"
}

func (st *sniState) loc() *time.Location {
	if st != nil && st.tz != "" {
		if l, err := time.LoadLocation(st.tz); err == nil {
			return l
		}
	}
	l, _ := time.LoadLocation(defaultSNITZ)
	return l
}

func (a *sniState) equal(b *sniState) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.hours != b.hours || a.tz != b.tz || a.modeOrAuto() != b.modeOrAuto() || len(a.list) != len(b.list) {
		return false
	}
	for i := range a.list {
		if a.list[i] != b.list[i] {
			return false
		}
	}
	return true
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,250}[A-Za-z0-9])?$`)

func parseSNIData(data string) *sniState {
	st := &sniState{}
	for _, ln := range strings.Split(data, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.HasPrefix(ln, "hours=") {
			st.hours, _ = strconv.Atoi(strings.TrimPrefix(ln, "hours="))
			continue
		}
		if strings.HasPrefix(ln, "tz=") {
			st.tz = strings.TrimPrefix(ln, "tz=")
			continue
		}
		if strings.HasPrefix(ln, "mode=") {
			if m := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(ln, "mode="))); m == "manual" || m == "auto" {
				st.mode = m
			}
			continue
		}
		if hostRe.MatchString(ln) && strings.Contains(ln, ".") {
			st.list = append(st.list, strings.ToLower(ln))
		}
	}
	if st.hours < 0 {
		st.hours = 0
	}
	// A domain listed twice would just take two slots; keep the first occurrence.
	seen := map[string]bool{}
	list := st.list[:0]
	for _, h := range st.list {
		if !seen[h] {
			seen[h] = true
			list = append(list, h)
		}
	}
	st.list = list
	return st
}

func (st *sniState) encode() string {
	var b strings.Builder
	fmt.Fprintf(&b, "hours=%d\n", st.hours)
	fmt.Fprintf(&b, "mode=%s\n", st.modeOrAuto())
	if st.tz != "" {
		fmt.Fprintf(&b, "tz=%s\n", st.tz)
	}
	for _, h := range st.list {
		b.WriteString(h + "\n")
	}
	return b.String()
}

func (t *tunnel) saveSNIFile(st *sniState) {
	if t.cfg.SNIFile == "" {
		return
	}
	tmp := t.cfg.SNIFile + ".tmp"
	if os.WriteFile(tmp, []byte(st.encode()), 0600) == nil {
		os.Rename(tmp, t.cfg.SNIFile)
	}
}

// loadSNIFile (re)reads the rotation file; used at start and on reload.
func (t *tunnel) loadSNIFile() {
	if t.cfg.SNIFile == "" {
		return
	}
	data, err := os.ReadFile(t.cfg.SNIFile)
	if err != nil {
		return
	}
	st := parseSNIData(string(data))
	if t.cfg.SNIScan && st.hours > 0 {
		st.hours = t.cfg.SNIHours
		st.tz = t.cfg.SNITZ
	}
	t.setSNIState(st, "file")
}

func (t *tunnel) setSNIState(st *sniState, source string) {
	if st.equal(t.sni.Load()) {
		return
	}
	t.sni.Store(st)
	if st.hours > 0 && len(st.list) > 0 {
		t.logf("SNI rotation (%s, %s list): every %dh (%s time) over %d domains: %s", source, st.modeOrAuto(), st.hours, st.loc(), len(st.list), strings.Join(st.list, ", "))
	} else {
		t.logf("SNI rotation off (%s)", source)
	}
	if t.cfg.Mode == "server" {
		t.broadcastSNI()
	}
}

func (t *tunnel) rotating() (*sniState, bool) {
	st := t.sni.Load()
	return st, st != nil && st.hours > 0 && len(st.list) > 0
}

// slotOf returns a global slot number and the start/end of the slot.
// Slots start at local midnight of the rotation timezone: with 4h -> 00-04, 04-08, ... 20-24.
func slotOf(st *sniState, now time.Time) (int64, time.Time, time.Time) {
	if slotUnit != time.Hour { // tests: plain unix slots
		period := int64(time.Duration(st.hours) * slotUnit)
		n := now.UnixNano() / period
		return n, time.Unix(0, n*period), time.Unix(0, (n+1)*period)
	}
	lt := now.In(st.loc())
	midnight := time.Date(lt.Year(), lt.Month(), lt.Day(), 0, 0, 0, 0, lt.Location())
	day := time.Date(lt.Year(), lt.Month(), lt.Day(), 0, 0, 0, 0, time.UTC).Unix() / 86400
	perDay := (24 + st.hours - 1) / st.hours
	k := lt.Hour() / st.hours
	start := midnight.Add(time.Duration(k*st.hours) * time.Hour)
	end := midnight.Add(time.Duration((k+1)*st.hours) * time.Hour)
	if k+1 >= perDay { // last slot of the day ends at the next local midnight
		end = time.Date(lt.Year(), lt.Month(), lt.Day()+1, 0, 0, 0, 0, lt.Location())
	}
	return day*int64(perDay) + int64(k), start, end
}

func (t *tunnel) activeSNI(now time.Time) string {
	if ov := t.sniOverride.Load(); ov != nil && now.Before(ov.until) {
		return ov.sni
	}
	if st, ok := t.rotating(); ok {
		n, _, _ := slotOf(st, now)
		return st.list[n%int64(len(st.list))]
	}
	if t.cfg.SNI != "" {
		return t.cfg.SNI
	}
	return sniCandidates[0]
}

func (t *tunnel) nextSwitch(now time.Time) time.Time {
	st, ok := t.rotating()
	if !ok {
		return time.Time{}
	}
	_, _, end := slotOf(st, now)
	return end
}

func (t *tunnel) renewSignal() <-chan struct{} {
	t.renewMu.Lock()
	defer t.renewMu.Unlock()
	return t.renewCh
}

func (t *tunnel) triggerRenew() {
	t.renewMu.Lock()
	close(t.renewCh)
	t.renewCh = make(chan struct{})
	t.renewMu.Unlock()
}

// rotationWatcher (client side) renews all links when the active SNI changes.
func (t *tunnel) rotationWatcher() {
	defer t.wg.Done()
	cur := t.activeSNI(time.Now())
	t.curSNI.Store(cur)
	tick := time.NewTicker(time.Second)
	if slotUnit < time.Second {
		tick.Reset(slotUnit / 10)
	}
	defer tick.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case now := <-tick.C:
			n := t.activeSNI(now)
			if n != cur {
				t.logf("SNI switch: %s -> %s (renewing links)", cur, n)
				cur = n
				t.curSNI.Store(n)
				t.triggerRenew()
			}
		}
	}
}

// ---------------------------------------------------------------- control channel

func (t *tunnel) sniControlMsg() string {
	st := t.sni.Load()
	if st == nil {
		return ""
	}
	if st.hours <= 0 || len(st.list) == 0 {
		return "SNIROT 0"
	}
	// The trailing mode field is ignored by older peers; newer ones keep it so the
	// foreign side can show whether the list is manual or auto.
	return fmt.Sprintf("SNIROT %d %s %s %s", st.hours, strings.Join(st.list, ","), st.loc(), st.modeOrAuto())
}

func (t *tunnel) broadcastSNI() {
	msg := t.sniControlMsg()
	if msg == "" {
		return
	}
	for _, l := range *t.pool.snap.Load() {
		if l.ctrl == nil {
			continue
		}
		select {
		case l.ctrl <- []byte(msg):
		default:
		}
	}
}

func (t *tunnel) handleControl(l *link, msg string) {
	f := strings.Fields(msg)
	if len(f) == 2 && (f[0] == "PING" || f[0] == "PONG") {
		ts, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			return
		}
		if f[0] == "PING" {
			if l != nil && l.ctrl != nil {
				select {
				case l.ctrl <- []byte("PONG " + f[1]):
				default:
				}
			}
		} else if l != nil {
			l.noteRTT(time.Duration(time.Now().UnixNano() - ts))
		}
		return
	}
	if t.cfg.Mode != "client" || t.cfg.SNIScan {
		return // a side that scans itself decides its own SNIs
	}
	if len(f) < 2 || f[0] != "SNIROT" {
		return
	}
	st := &sniState{}
	st.hours, _ = strconv.Atoi(f[1])
	if st.hours > 0 && len(f) > 2 {
		st = parseSNIData("hours=" + f[1] + "\n" + strings.ReplaceAll(f[2], ",", "\n"))
		if len(f) > 3 {
			if _, err := time.LoadLocation(f[3]); err == nil {
				st.tz = f[3]
			}
		}
		if len(f) > 4 && (f[4] == "manual" || f[4] == "auto") {
			st.mode = f[4]
		}
	}
	if st.hours <= 0 || len(st.list) == 0 {
		st = &sniState{}
	}
	if st.equal(t.sni.Load()) {
		return
	}
	t.saveSNIFile(st)
	t.setSNIState(st, "from other server")
}

// ---------------------------------------------------------------- scanner

type scanResult struct {
	host string
	rtt  time.Duration
	err  error
}

// replaced in tests
var scanDial = func(ctx context.Context, host string) (time.Duration, error) {
	d := net.Dialer{Timeout: 4 * time.Second}
	start := time.Now()
	conn, err := tls.DialWithDialer(&d, "tcp", net.JoinHostPort(host, "443"),
		&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return 0, err
	}
	el := time.Since(start)
	conn.Close()
	return el, nil
}

// scanSNIs checks every candidate twice and returns all results, working ones first (fastest first).
func scanSNIs(ctx context.Context, cands []string) []scanResult {
	res := make([]scanResult, len(cands))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, h := range cands {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := scanResult{host: h}
			for a := 0; a < 2; a++ {
				if ctx.Err() != nil {
					break
				}
				el, err := scanDial(ctx, h)
				if err != nil {
					r.err = err
					break
				}
				if r.rtt == 0 || el < r.rtt {
					r.rtt = el
				}
				r.err = nil
			}
			res[i] = r
		}(i, h)
	}
	wg.Wait()
	sort.SliceStable(res, func(i, j int) bool {
		if (res[i].err == nil) != (res[j].err == nil) {
			return res[i].err == nil
		}
		return res[i].rtt < res[j].rtt
	})
	return res
}

func bestN(res []scanResult, n int) []string {
	var out []string
	for _, r := range res {
		if r.err == nil && len(out) < n {
			out = append(out, r.host)
		}
	}
	return out
}

func (t *tunnel) scanLoop() {
	defer t.wg.Done()
	fresh := false
	if fi, err := os.Stat(t.cfg.SNIFile); err == nil && time.Since(fi.ModTime()) < scanEvery {
		if _, ok := t.rotating(); ok {
			fresh = true
		}
	}
	if !fresh {
		t.scanOnce()
	}
	tick := time.NewTicker(scanEvery)
	defer tick.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-tick.C:
			t.scanOnce()
		}
	}
}

func (t *tunnel) manualSNIList() bool {
	st := t.sni.Load()
	return st != nil && st.modeOrAuto() == "manual" && len(st.list) > 0
}

func (t *tunnel) scanOnce() {
	// A manual list is the operator's choice: the daily rescan must never
	// replace it. It only runs again if the operator switches back to auto.
	if t.manualSNIList() {
		t.logf("SNI list is manual (%d domains) - daily auto-rescan skipped, list kept", len(t.sni.Load().list))
		return
	}
	ctx, cancel := context.WithTimeout(t.ctx, 60*time.Second)
	defer cancel()
	list := bestN(scanSNIs(ctx, sniCandidates), 6)
	if len(list) < 2 {
		t.logf("SNI scan found only %d working domains - keeping the previous list", len(list))
		return
	}
	if t.manualSNIList() { // switched to manual while this scan was running
		t.logf("SNI list became manual during scan - scan result discarded, manual list kept")
		return
	}
	st := &sniState{hours: t.cfg.SNIHours, list: list, tz: t.cfg.SNITZ, mode: "auto"}
	t.saveSNIFile(st)
	t.setSNIState(st, "scan")
}

// scanCLI is the auto scan: keep the best n, rescan daily.
func scanCLI(n int, out string, hours int, tz string) int {
	return scanCLIMode(n, out, hours, tz, "auto", os.Stdin, os.Stdout)
}

// scanCLIMode runs one scan in one of three modes:
//
//	auto         keep the best n automatically (daily rescan stays on)
//	pick         show coded results; the operator chooses several SNIs by code
//	replace-one  show the current list, then coded results; the operator
//	             replaces exactly one entry by code, the rest is untouched
//
// pick and replace-one save a manual list, which the daily rescan never
// overwrites. Exit codes: 0 saved, 1 scan/write failure, 2 cancelled with
// no change (the previous list, if any, is left exactly as it was).
func scanCLIMode(n int, out string, hours int, tz string, mode string, in io.Reader, w io.Writer) int {
	if n < 2 {
		n = 2
	}
	var current []string
	if out != "" {
		if data, err := os.ReadFile(out); err == nil {
			if st := parseSNIData(string(data)); st.hours > 0 {
				current = st.list
			}
		}
	}
	reader := bufio.NewReader(in)
	slot := -1
	if mode == "replace-one" {
		if len(current) == 0 {
			fmt.Fprintln(w, "No current rotation list to edit. Choose a whole list first (scan + codes).")
			return 1
		}
		s, err := promptCurrentSlot(reader, w, current)
		if err != nil {
			fmt.Fprintln(w, "Cancelled - nothing changed.")
			return 2
		}
		slot = s
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fmt.Fprintf(w, "Scanning %d popular domains (real TLS handshake from this server)...\n", len(sniCandidates))
	res := scanSNIs(ctx, sniCandidates)
	best := bestN(res, n)
	if len(best) < 2 {
		printScanResults(w, res, current, nil)
		fmt.Fprintf(w, "Only %d working domains found - nothing changed.\n", len(best))
		return 1
	}

	var list []string
	stateMode := "auto"
	switch mode {
	case "pick":
		printScanResults(w, res, current, nil)
		picked, err := promptCodeSelection(reader, w, res, n)
		if err != nil {
			fmt.Fprintln(w, "Cancelled - nothing changed.")
			return 2
		}
		list, stateMode = picked, "manual"
	case "replace-one":
		printScanResults(w, res, current, nil)
		host, err := promptReplacementCode(reader, w, res, current, slot)
		if err != nil {
			fmt.Fprintln(w, "Cancelled - nothing changed.")
			return 2
		}
		list = append([]string(nil), current...)
		list[slot] = host
		stateMode = "manual"
	default: // auto
		printScanResults(w, res, current, best)
		list = best
	}

	if out == "" {
		fmt.Fprintf(w, "Selected (%s): %s\n", stateMode, strings.Join(list, ", "))
		return 0
	}
	st := &sniState{hours: hours, list: list, tz: tz, mode: stateMode}
	tmp := out + ".tmp"
	if err := os.WriteFile(tmp, []byte(st.encode()), 0600); err != nil {
		fmt.Fprintln(w, "write:", err)
		return 1
	}
	if err := os.Rename(tmp, out); err != nil {
		fmt.Fprintln(w, "write:", err)
		return 1
	}
	if stateMode == "manual" {
		fmt.Fprintf(w, "Saved your manual list: %d SNIs, switching every %d hours.\n", len(list), hours)
		fmt.Fprintln(w, "Daily auto-rescan will NOT overwrite this list. Edit it any time from Edit -> SNI rotation.")
	} else {
		fmt.Fprintf(w, "Saved %d domains (auto), switching every %d hours. Daily rescan stays on.\n", len(list), hours)
	}
	return 0
}

// slotsCLI prints today's schedule of a rotation file (used by the menu).
func slotsCLI(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Println("no rotation file")
		return 1
	}
	st := parseSNIData(string(data))
	if st.hours <= 0 || len(st.list) == 0 {
		fmt.Println("SNI rotation is off")
		return 0
	}
	loc := st.loc()
	now := time.Now()
	lt := now.In(loc)
	day := time.Date(lt.Year(), lt.Month(), lt.Day(), 0, 0, 0, 0, loc)
	if st.modeOrAuto() == "manual" {
		fmt.Printf("Mode: MANUAL list (chosen by you, %d SNIs) - daily auto-rescan will not overwrite it.\n", len(st.list))
	} else {
		fmt.Printf("Mode: AUTO list (best %d, rescanned daily).\n", len(st.list))
	}
	printCurrentSNIList(os.Stdout, st.list)
	fmt.Printf("\nSchedule for today (%s time, every %dh):\n", loc, st.hours)
	for at := day; at.Before(day.AddDate(0, 0, 1)); {
		n, a, b := slotOf(st, at)
		mark := "  "
		if !now.Before(a) && now.Before(b) {
			mark = "->"
		}
		fmt.Printf("  %s %s - %s   %s\n", mark, a.In(loc).Format("15:04"), b.In(loc).Format("15:04"), st.list[n%int64(len(st.list))])
		at = b
	}
	return 0
}
