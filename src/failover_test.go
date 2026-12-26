package main

import (
	"testing"
	"time"
)

func TestServersConfigAndEndpointRotation(t *testing.T) {
	c, err := parseConfig("1", []byte("MODE=client\nSERVERS=a.example:443, b.example:8443\nFP=abc\nPSK=x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "a.example:443" || len(c.endpoints()) != 2 {
		t.Fatalf("bad endpoints: %+v", c)
	}
	tn := newTunnel(c, "h")
	if tn.nextEndpoint() != "a.example:443" {
		t.Fatal("first endpoint wrong")
	}
	tn.endpointIdx.Add(1)
	if tn.nextEndpoint() != "b.example:8443" {
		t.Fatal("endpoint did not rotate")
	}
	// legacy single SERVER still works
	c2, err := parseConfig("1", []byte("MODE=client\nSERVER=a.example:443\nFP=abc\nPSK=x\n"))
	if err != nil || len(c2.endpoints()) != 1 {
		t.Fatalf("legacy SERVER broken: %v %+v", err, c2)
	}
}

func TestSNIFailover(t *testing.T) {
	tn, _ := mkTestTunnel(0)
	tn.sni.Store(&sniState{hours: 4, list: []string{"a.com", "b.com", "c.com"}, tz: "Asia/Tehran"})
	now := time.Now()
	cur := tn.activeSNI(now)
	if tn.noteDialFailure(now) || tn.noteDialFailure(now) {
		t.Fatal("failover before 3 failures")
	}
	if !tn.noteDialFailure(now) {
		t.Fatal("no failover after 3 failures with no healthy links")
	}
	if tn.activeSNI(now) == cur {
		t.Fatal("active SNI did not advance")
	}
	// cooldown: immediate further failures do not fail over again
	tn.noteDialFailure(now)
	tn.noteDialFailure(now)
	if tn.noteDialFailure(now) {
		t.Fatal("failover during cooldown")
	}
	// a healthy link prevents failover
	tn2, ls := mkTestTunnel(1)
	_ = ls
	tn2.sni.Store(&sniState{hours: 4, list: []string{"a.com", "b.com"}, tz: "Asia/Tehran"})
	for i := 0; i < 5; i++ {
		if tn2.noteDialFailure(now) {
			t.Fatal("failover despite healthy link")
		}
	}
	// success resets the failure counter
	tn3, _ := mkTestTunnel(0)
	tn3.sni.Store(&sniState{hours: 4, list: []string{"a.com", "b.com"}, tz: "Asia/Tehran"})
	tn3.noteDialFailure(now)
	tn3.noteDialFailure(now)
	tn3.noteDialSuccess()
	if tn3.noteDialFailure(now) || tn3.noteDialFailure(now) {
		t.Fatal("counter not reset by success")
	}
}
