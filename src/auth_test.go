package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAuthV2Response(t *testing.T) {
	key := authToken("psk")
	sid := []byte{1, 2, 3, 4, 5, 6, 0xC2, 0x12}
	a := authV2Response(key, bytes.Repeat([]byte{1}, 32), sid)
	b := authV2Response(key, bytes.Repeat([]byte{2}, 32), sid)
	c := authV2Response(authToken("other"), bytes.Repeat([]byte{1}, 32), sid)
	if bytes.Equal(a, b) {
		t.Fatal("response does not depend on nonce (replayable)")
	}
	if bytes.Equal(a, c) {
		t.Fatal("response does not depend on PSK")
	}
	if _, err := parseConfig("1", []byte("MODE=client\nSERVER=a:443\nFP=x\nPSK=y\nAUTH=bogus\n")); err == nil {
		t.Fatal("bad AUTH value accepted")
	}
}

func TestHandshakeLimiter(t *testing.T) {
	h := newHandshakeLimiter()
	now := time.Now()
	for i := 0; i < 240; i++ {
		if !h.allow("1.2.3.4", now) {
			t.Fatalf("legitimate burst blocked at %d", i)
		}
	}
	if h.allow("1.2.3.4", now) {
		t.Fatal("per-IP limit not enforced")
	}
	if !h.allow("5.6.7.8", now) {
		t.Fatal("other IP blocked by per-IP limit")
	}
	if !h.allow("1.2.3.4", now.Add(61*time.Second)) {
		t.Fatal("window did not reset")
	}
}

// AUTH=required on both sides: v2 works, a v1-only client is rejected,
// and a wrong PSK gets no link.
func TestAuthRequired(t *testing.T) {
	dir := t.TempDir()
	c1, k1, fp1 := mkCert(t, dir, "a", "www.a.com")
	addr := freePort(t)
	sdir, cdir := filepath.Join(dir, "s"), filepath.Join(dir, "c")
	os.MkdirAll(sdir, 0700)
	os.MkdirAll(cdir, 0700)
	writeConf(t, sdir, "1", "MODE=server\nLISTEN="+addr+"\nCERT="+c1+"\nKEY="+k1+"\nPSK=secret\nAUTH=required\nTUN=as1\n")
	writeConf(t, cdir, "1", "MODE=client\nSERVER="+addr+"\nSNI=www.a.com\nFP="+fp1+"\nPSK=secret\nAUTH=required\nTUN=ac1\nCONNS=2\nLIFETIME=0\n")
	writeConf(t, cdir, "2", "MODE=client\nSERVER="+addr+"\nSNI=www.a.com\nFP="+fp1+"\nPSK=secret\nAUTH=v1\nTUN=ac2\nCONNS=1\nLIFETIME=0\n")
	writeConf(t, cdir, "3", "MODE=client\nSERVER="+addr+"\nSNI=www.a.com\nFP="+fp1+"\nPSK=wrong\nAUTH=required\nTUN=ac3\nCONNS=1\nLIFETIME=0\n")
	sm, cm := newManager(), newManager()
	sm.dir, cm.dir = sdir, cdir
	sm.reload()
	cm.reload()
	defer sm.stopAll()
	defer cm.stopAll()
	waitLinks(t, cm, "1", 2)
	time.Sleep(2 * time.Second)
	cm.mu.Lock()
	n2 := cm.tunnels["2"].pool.count()
	n3 := cm.tunnels["3"].pool.count()
	cm.mu.Unlock()
	if n2 != 0 {
		t.Fatal("v1 client accepted by AUTH=required server")
	}
	if n3 != 0 {
		t.Fatal("wrong PSK accepted under auth v2")
	}
	// traffic still flows over the v2 links
	dev("ac1").in <- mkPkt(1000, 1, 600)
	if got := recvN(t, dev("as1"), 1, 3*time.Second); len(got) != 1 {
		t.Fatal("no traffic over auth v2 link")
	}
}
