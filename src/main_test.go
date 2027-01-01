package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------- fake device

type chanDev struct {
	in, out chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newChanDev() *chanDev {
	return &chanDev{in: make(chan []byte, 100000), out: make(chan []byte, 100000), closed: make(chan struct{})}
}
func (d *chanDev) Read(b []byte) (int, error) {
	select {
	case p := <-d.in:
		return copy(b, p), nil
	case <-d.closed:
		return 0, io.EOF
	}
}
func (d *chanDev) Write(b []byte) (int, error) {
	select {
	case d.out <- append([]byte(nil), b...):
	default:
	}
	return len(b), nil
}
func (d *chanDev) Close() error { d.once.Do(func() { close(d.closed) }); return nil }

var devMu sync.Mutex
var devs = map[string]*chanDev{} // key: Tun name

func init() {
	runHooks = false
	openDev = func(c *config) (packetDev, error) {
		devMu.Lock()
		defer devMu.Unlock()
		d := newChanDev()
		devs[c.Tun] = d
		return d, nil
	}
}
func dev(name string) *chanDev { devMu.Lock(); defer devMu.Unlock(); return devs[name] }

// ---------------------------------------------------------------- helpers

func mkPkt(srcPort, seq int, size int) []byte {
	inner := make([]byte, size)
	inner[0] = 0x45
	inner[9] = 6
	copy(inner[12:20], []byte{172, 30, 1, 1, 172, 30, 1, 2})
	inner[20] = byte(srcPort >> 8)
	inner[21] = byte(srcPort)
	inner[22] = 0x01
	inner[23] = 0xbb
	inner[size-4] = byte(seq >> 24)
	inner[size-3] = byte(seq >> 16)
	inner[size-2] = byte(seq >> 8)
	inner[size-1] = byte(seq)
	gre := append([]byte{0, 0, 0x08, 0x00}, inner...)
	outer := make([]byte, 20)
	outer[0] = 0x45
	outer[9] = 47
	copy(outer[12:20], []byte{10, 250, 1, 1, 10, 250, 1, 2})
	return append(outer, gre...)
}
func pktPort(p []byte) int { return int(p[44])<<8 | int(p[45]) }
func pktSeq(p []byte) int {
	n := len(p)
	return int(p[n-4])<<24 | int(p[n-3])<<16 | int(p[n-2])<<8 | int(p[n-1])
}

func mkCert(t *testing.T, dir, name, sni string) (string, string, string) {
	c, k := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
		"-days", "30", "-subj", "/CN="+sni, "-keyout", k, "-out", c).CombinedOutput()
	if err != nil {
		t.Fatal(string(out))
	}
	pair, err := tls.LoadX509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(pair.Certificate[0])
	return c, k, hex.EncodeToString(s[:])
}

func freePort(t *testing.T) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	a := ln.Addr().String()
	ln.Close()
	return a
}

func writeConf(t *testing.T, dir, id, body string) {
	if err := os.WriteFile(filepath.Join(dir, id+".conf"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func waitLinks(t *testing.T, m *manager, id string, n int) {
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		tt := m.tunnels[id]
		m.mu.Unlock()
		if tt != nil && tt.pool.count() >= n {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("tunnel %s: links did not reach %d", id, n)
}

func recvN(t *testing.T, d *chanDev, n int, timeout time.Duration) [][]byte {
	var got [][]byte
	to := time.After(timeout)
	for len(got) < n {
		select {
		case p := <-d.out:
			got = append(got, p)
		case <-to:
			return got
		}
	}
	return got
}

// ---------------------------------------------------------------- tests

// Two Iran clients -> one foreign server port (shared), different PSK/SNI, traffic isolated.
func TestSharedPortMultiTunnel(t *testing.T) {
	dir := t.TempDir()
	sdir, cdir := filepath.Join(dir, "s"), filepath.Join(dir, "c")
	os.MkdirAll(sdir, 0700)
	os.MkdirAll(cdir, 0700)
	c1, k1, fp1 := mkCert(t, dir, "a", "www.a.com")
	c2, k2, fp2 := mkCert(t, dir, "b", "www.b.com")
	addr := freePort(t)
	writeConf(t, sdir, "1", "MODE=server\nLISTEN="+addr+"\nCERT="+c1+"\nKEY="+k1+"\nSNI=www.a.com\nPSK=p1\nTUN=s1\n")
	writeConf(t, sdir, "2", "MODE=server\nLISTEN="+addr+"\nCERT="+c2+"\nKEY="+k2+"\nSNI=www.b.com\nPSK=p2\nTUN=s2\n")
	writeConf(t, cdir, "1", "MODE=client\nSERVER="+addr+"\nSNI=www.a.com\nFP="+fp1+"\nPSK=p1\nTUN=c1\nCONNS=3\n")
	writeConf(t, cdir, "2", "MODE=client\nSERVER="+addr+"\nSNI=www.b.com\nFP="+fp2+"\nPSK=p2\nTUN=c2\nCONNS=2\n")
	sm, cm := newManager(), newManager()
	sm.dir, cm.dir = sdir, cdir
	sm.reload()
	cm.reload()
	defer sm.stopAll()
	defer cm.stopAll()
	waitLinks(t, cm, "1", 3)
	waitLinks(t, cm, "2", 2)
	waitLinks(t, sm, "1", 3)
	waitLinks(t, sm, "2", 2)
	for i := 0; i < 200; i++ {
		dev("c1").in <- mkPkt(1000+i%7, i, 1400)
		dev("c2").in <- mkPkt(2000+i%5, i, 1400)
	}
	g1 := recvN(t, dev("s1"), 200, 5*time.Second)
	g2 := recvN(t, dev("s2"), 200, 5*time.Second)
	if len(g1) != 200 || len(g2) != 200 {
		t.Fatalf("got %d / %d", len(g1), len(g2))
	}
	for _, p := range g1 {
		if pktPort(p) >= 2000 {
			t.Fatal("tunnel 2 traffic leaked into tunnel 1")
		}
	}
	// reverse direction on tunnel 2
	big := mkPkt(9, 1, 8900)
	dev("s2").in <- big
	if r := recvN(t, dev("c2"), 1, 3*time.Second); len(r) != 1 || !bytes.Equal(r[0], big) {
		t.Fatal("reverse direction failed")
	}
	if len(dev("c1").out) != 0 {
		t.Fatal("reverse packet delivered to wrong tunnel")
	}
	// probe gets nginx
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: "www.b.com"})
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, _ := io.ReadAll(c)
	if !bytes.Contains(resp, []byte("404 Not Found")) || !bytes.Contains(resp, []byte("nginx")) {
		t.Fatalf("probe resp: %q", resp)
	}
	// wrong psk rejected
	writeConf(t, cdir, "3", "MODE=client\nSERVER="+addr+"\nSNI=www.a.com\nFP="+fp1+"\nPSK=wrong\nTUN=c3\nCONNS=1\n")
	cm.reload()
	time.Sleep(1500 * time.Millisecond)
	cm.mu.Lock()
	n3 := cm.tunnels["3"].pool.count()
	cm.mu.Unlock()
	if n3 != 0 {
		t.Fatal("wrong PSK got a link")
	}
}

// ---------------------------------------------------------------- freezable proxy

type proxy struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	conns  []*pconn
}
type pconn struct{ frozen atomic.Bool }

func newProxy(t *testing.T, target string) *proxy {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	p := &proxy{ln: ln, target: target}
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", target)
			if err != nil {
				a.Close()
				continue
			}
			pc := &pconn{}
			p.mu.Lock()
			p.conns = append(p.conns, pc)
			p.mu.Unlock()
			pipe := func(dst, src net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := src.Read(buf)
					for pc.frozen.Load() {
						time.Sleep(50 * time.Millisecond) // black-hole: hold data, never deliver
						if err != nil {
							return
						}
					}
					if n > 0 {
						if _, e := dst.Write(buf[:n]); e != nil {
							return
						}
					}
					if err != nil {
						dst.Close()
						return
					}
				}
			}
			go pipe(a, b)
			go pipe(b, a)
		}
	}()
	return p
}

// A link that silently stalls must be avoided within seconds and replaced.
func TestStalledLinkFailover(t *testing.T) {
	dir := t.TempDir()
	c1, k1, fp1 := mkCert(t, dir, "a", "www.a.com")
	addr := freePort(t)
	pr := newProxy(t, addr)
	sdir, cdir := filepath.Join(dir, "s"), filepath.Join(dir, "c")
	os.MkdirAll(sdir, 0700)
	os.MkdirAll(cdir, 0700)
	writeConf(t, sdir, "5", "MODE=server\nLISTEN="+addr+"\nCERT="+c1+"\nKEY="+k1+"\nPSK=x\nTUN=fs5\n")
	writeConf(t, cdir, "5", "MODE=client\nSERVER="+pr.ln.Addr().String()+"\nSNI=www.a.com\nFP="+fp1+"\nPSK=x\nTUN=fc5\nCONNS=4\nLIFETIME=0\n")
	sm, cm := newManager(), newManager()
	sm.dir, cm.dir = sdir, cdir
	sm.reload()
	cm.reload()
	defer sm.stopAll()
	defer cm.stopAll()
	waitLinks(t, cm, "5", 4)
	time.Sleep(300 * time.Millisecond)
	pr.mu.Lock()
	pr.conns[0].frozen.Store(true)
	pr.mu.Unlock()
	t.Log("froze link 1")
	start := time.Now()
	// send 16 flows continuously for 14s, measure delivery in the window 8s..14s after freeze
	stop := make(chan struct{})
	var sent atomic.Int64
	go func() {
		seq := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			for f := 0; f < 16; f++ {
				dev("fc5").in <- mkPkt(3000+f, seq, 600)
			}
			sent.Add(16)
			seq++
			time.Sleep(20 * time.Millisecond)
		}
	}()
	var lateDelivered, lateSent int64
	var markSent int64
	out := dev("fs5").out
	for time.Since(start) < 14*time.Second {
		select {
		case <-out:
			if time.Since(start) > 8*time.Second {
				lateDelivered++
			}
		case <-time.After(100 * time.Millisecond):
		}
		if markSent == 0 && time.Since(start) > 8*time.Second {
			markSent = sent.Load()
		}
	}
	close(stop)
	lateSent = sent.Load() - markSent
	ratio := float64(lateDelivered) / float64(lateSent)
	cm.mu.Lock()
	links := cm.tunnels["5"].pool.count()
	rc := cm.tunnels["5"].reconnects.Load()
	cm.mu.Unlock()
	t.Logf("after stall: delivered %.1f%% of traffic, links=%d reconnects=%d", ratio*100, links, rc)
	if ratio < 0.97 {
		t.Fatalf("traffic not moved off stalled link: %.1f%%", ratio*100)
	}
	if rc < 1 {
		t.Fatal("stalled link was never dropped")
	}
}

// Periodic make-before-break renewal must not lose or reorder flows.
func TestLinkRenewal(t *testing.T) {
	lifetimeUnit = 100 * time.Millisecond
	defer func() { lifetimeUnit = time.Minute }()
	dir := t.TempDir()
	c1, k1, fp1 := mkCert(t, dir, "a", "www.a.com")
	addr := freePort(t)
	sdir, cdir := filepath.Join(dir, "s"), filepath.Join(dir, "c")
	os.MkdirAll(sdir, 0700)
	os.MkdirAll(cdir, 0700)
	writeConf(t, sdir, "7", "MODE=server\nLISTEN="+addr+"\nCERT="+c1+"\nKEY="+k1+"\nPSK=x\nTUN=rs7\n")
	writeConf(t, cdir, "7", "MODE=client\nSERVER="+addr+"\nSNI=www.a.com\nFP="+fp1+"\nPSK=x\nTUN=rc7\nCONNS=3\nLIFETIME=8\n") // ~0.8s
	sm, cm := newManager(), newManager()
	sm.dir, cm.dir = sdir, cdir
	sm.reload()
	cm.reload()
	defer sm.stopAll()
	defer cm.stopAll()
	waitLinks(t, cm, "7", 3)
	total := 0
	last := map[int]int{}
	got := 0
	deadline := time.Now().Add(5 * time.Second)
	seq := 0
	for time.Now().Before(deadline) {
		for f := 0; f < 8; f++ {
			dev("rc7").in <- mkPkt(4000+f, seq, 1000)
			total++
		}
		seq++
		time.Sleep(5 * time.Millisecond)
	drain:
		for {
			select {
			case p := <-dev("rs7").out:
				got++
				port, s := pktPort(p), pktSeq(p)
				if v, ok := last[port]; ok && s <= v {
					t.Fatalf("reordered flow %d: %d after %d", port, s, v)
				}
				last[port] = s
			default:
				break drain
			}
		}
	}
	got += len(recvN(t, dev("rs7"), total-got, 2*time.Second))
	t.Logf("renewal: %d/%d delivered (%.2f%%)", got, total, float64(got)*100/float64(total))
	if float64(got) < float64(total)*0.995 {
		t.Fatalf("too much loss during renewals")
	}
}

// Reload only restarts changed tunnels.
func TestReload(t *testing.T) {
	dir := t.TempDir()
	c1, k1, _ := mkCert(t, dir, "a", "www.a.com")
	sdir := filepath.Join(dir, "s")
	os.MkdirAll(sdir, 0700)
	a1, a2 := freePort(t), freePort(t)
	writeConf(t, sdir, "1", "MODE=server\nLISTEN="+a1+"\nCERT="+c1+"\nKEY="+k1+"\nPSK=x\nTUN=l1\n")
	writeConf(t, sdir, "2", "MODE=server\nLISTEN="+a2+"\nCERT="+c1+"\nKEY="+k1+"\nPSK=y\nTUN=l2\n")
	os.WriteFile(filepath.Join(sdir, "bad.conf"), []byte("garbage"), 0600)
	m := newManager()
	m.dir = sdir
	m.reload()
	defer m.stopAll()
	if len(m.tunnels) != 2 {
		t.Fatalf("want 2 tunnels, got %d", len(m.tunnels))
	}
	t1, t2 := m.tunnels["1"], m.tunnels["2"]
	writeConf(t, sdir, "2", "MODE=server\nLISTEN="+a2+"\nCERT="+c1+"\nKEY="+k1+"\nPSK=changed\nTUN=l2\n")
	m.reload()
	if m.tunnels["1"] != t1 || m.tunnels["2"] == t2 {
		t.Fatal("reload restarted the wrong tunnels")
	}
	os.Remove(filepath.Join(sdir, "1.conf"))
	m.reload()
	if _, ok := m.tunnels["1"]; ok || len(m.listeners) != 1 {
		t.Fatalf("tunnel 1 not removed or listener leak (%d)", len(m.listeners))
	}
	if _, err := net.Dial("tcp", a1); err == nil {
		t.Fatal("listener of removed tunnel still open")
	}
	writeConf(t, sdir, "2", "ENABLED=no\nMODE=server\nLISTEN="+a2+"\nCERT="+c1+"\nKEY="+k1+"\nPSK=changed\nTUN=l2\n")
	m.reload()
	if len(m.tunnels) != 0 || len(m.listeners) != 0 {
		t.Fatal("disabled tunnel still running")
	}
}

func TestThroughput(t *testing.T) {
	dir := t.TempDir()
	c1, k1, fp1 := mkCert(t, dir, "a", "www.a.com")
	addr := freePort(t)
	sdir, cdir := filepath.Join(dir, "s"), filepath.Join(dir, "c")
	os.MkdirAll(sdir, 0700)
	os.MkdirAll(cdir, 0700)
	writeConf(t, sdir, "9", "MODE=server\nLISTEN="+addr+"\nCERT="+c1+"\nKEY="+k1+"\nPSK=x\nTUN=ts9\n")
	writeConf(t, cdir, "9", "MODE=client\nSERVER="+addr+"\nSNI=www.a.com\nFP="+fp1+"\nPSK=x\nTUN=tc9\nCONNS=4\n")
	sm, cm := newManager(), newManager()
	sm.dir, cm.dir = sdir, cdir
	sm.reload()
	cm.reload()
	defer sm.stopAll()
	defer cm.stopAll()
	waitLinks(t, cm, "9", 4)
	N := 100000
	start := time.Now()
	go func() {
		for i := 0; i < N; i++ {
			dev("tc9").in <- mkPkt(1000+i%64, i, 8900)
		}
	}()
	got := 0
	var lastAt time.Time
	for {
		select {
		case <-dev("ts9").out:
			got++
			lastAt = time.Now()
			continue
		case <-time.After(1 * time.Second):
		}
		break
	}
	el := lastAt.Sub(start).Seconds()
	t.Logf("%d/%d pkts x 8.9KB in %.2fs = %.0f Mbit/s", got, N, el, float64(got)*8900*8/el/1e6)
}

// Reverse-mode style: the listener owns the SNI list and pushes it; the client rotates.
func TestSNIRotationPushed(t *testing.T) {
	slotUnit = 400 * time.Millisecond
	defer func() { slotUnit = time.Hour }()
	dir := t.TempDir()
	c1, k1, fp1 := mkCert(t, dir, "a", "www.speedtest.net")
	addr := freePort(t)
	sdir, cdir := filepath.Join(dir, "s"), filepath.Join(dir, "c")
	os.MkdirAll(sdir, 0700)
	os.MkdirAll(cdir, 0700)
	os.WriteFile(filepath.Join(sdir, "11.sni"), []byte("hours=1\nwww.speedtest.net\ndl.google.com\nwww.microsoft.com\n"), 0600)
	writeConf(t, sdir, "11", "MODE=server\nLISTEN="+addr+"\nCERT="+c1+"\nKEY="+k1+"\nSNI=www.speedtest.net\nPSK=x\nTUN=ss11\n")
	writeConf(t, cdir, "11", "MODE=client\nSERVER="+addr+"\nSNI=www.speedtest.net\nFP="+fp1+"\nPSK=x\nTUN=sc11\nCONNS=3\nLIFETIME=0\n")
	sm, cm := newManager(), newManager()
	sm.dir, cm.dir = sdir, cdir
	sm.reload()
	cm.reload()
	defer sm.stopAll()
	defer cm.stopAll()
	waitLinks(t, cm, "11", 3)
	seen := map[string]bool{}
	last := map[int]int{}
	sent, got, seq := 0, 0, 0
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for f := 0; f < 6; f++ {
			dev("sc11").in <- mkPkt(5000+f, seq, 800)
			sent++
		}
		seq++
		time.Sleep(4 * time.Millisecond)
		sm.mu.Lock()
		seen[sm.tunnels["11"].seenSNI.Load().(string)] = true
		sm.mu.Unlock()
	drain:
		for {
			select {
			case p := <-dev("ss11").out:
				got++
				port, s := pktPort(p), pktSeq(p)
				if v, ok := last[port]; ok && s <= v {
					t.Fatalf("reordered flow %d", port)
				}
				last[port] = s
			default:
				break drain
			}
		}
	}
	got += len(recvN(t, dev("ss11"), sent-got, 2*time.Second))
	data, _ := os.ReadFile(filepath.Join(cdir, "11.sni"))
	t.Logf("server saw SNIs %v; delivered %d/%d; client file: %q", seen, got, sent, string(data))
	if !strings.Contains(string(data), "dl.google.com") {
		t.Fatal("client did not receive/persist the pushed SNI list")
	}
	n := 0
	for _, s := range []string{"www.speedtest.net", "dl.google.com", "www.microsoft.com"} {
		if seen[s] {
			n++
		}
	}
	if n < 2 {
		t.Fatalf("client did not rotate SNIs: %v", seen)
	}
	if float64(got) < float64(sent)*0.995 {
		t.Fatalf("loss during SNI switches: %d/%d", got, sent)
	}
	// turning rotation off on the listener propagates
	os.WriteFile(filepath.Join(sdir, "11.sni"), []byte("hours=0\n"), 0600)
	sm.reload()
	time.Sleep(500 * time.Millisecond)
	cm.mu.Lock()
	_, rot := cm.tunnels["11"].rotating()
	cm.mu.Unlock()
	if rot {
		t.Fatal("rotation-off was not propagated to the client")
	}
}

func TestSNIScanner(t *testing.T) {
	old := scanDial
	defer func() { scanDial = old }()
	scanDial = func(ctx context.Context, host string) (time.Duration, error) {
		if strings.Contains(host, "google") || strings.Contains(host, "github") {
			return 0, errors.New("blocked")
		}
		return time.Duration(len(host)) * time.Millisecond, nil
	}
	res := scanSNIs(context.Background(), sniCandidates)
	best := bestN(res, 6)
	if len(best) != 6 {
		t.Fatalf("want 6, got %v", best)
	}
	for i, h := range best {
		if strings.Contains(h, "google") || strings.Contains(h, "github") {
			t.Fatal("blocked domain picked")
		}
		if i > 0 && len(h) < len(best[i-1]) {
			t.Fatal("not sorted by speed")
		}
	}
	dir := t.TempDir()
	c := &config{ID: "1", Mode: "client", SNIScan: true, SNIHours: 3, SNIFile: filepath.Join(dir, "1.sni"), MTU: 1500, PSK: "x"}
	tt := newTunnel(c, "h")
	tt.scanOnce()
	data, _ := os.ReadFile(c.SNIFile)
	if !strings.HasPrefix(string(data), "hours=3\nmode=auto\n") || strings.Count(string(data), "\n") != 8 {
		t.Fatalf("bad sni file: %q", data)
	}
	t.Logf("picked: %v", best)
}

func TestSlotsTehran(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Tehran")
	st := &sniState{hours: 4, list: []string{"a.com", "b.com", "c.com", "d.com", "e.com", "f.com"}, tz: "Asia/Tehran"}
	at := func(h, m int) time.Time { return time.Date(2026, 12, 5, h, m, 0, 0, loc) }
	n0, a, b := slotOf(st, at(3, 59))
	n1, a1, _ := slotOf(st, at(4, 0))
	if n1 != n0+1 || a.In(loc).Hour() != 0 || b.In(loc).Hour() != 4 || a1.In(loc).Hour() != 4 {
		t.Fatalf("bad boundaries: %v %v %v", a, b, a1)
	}
	n5, _, e := slotOf(st, at(23, 30))
	nNext, _, _ := slotOf(st, at(23, 30).Add(time.Hour))
	if e.In(loc).Hour() != 0 || nNext != n5+1 {
		t.Fatalf("day wrap wrong: end %v", e)
	}
	// 6 slots/day and 6 domains: each 4h block of the day keeps its own domain, every day
	seen := map[int64]bool{}
	for h := 0; h < 24; h += 4 {
		n, _, _ := slotOf(st, at(h, 10))
		seen[n%6] = true
	}
	if len(seen) != 6 {
		t.Fatalf("expected 6 different domains per day, got %d", len(seen))
	}
}
