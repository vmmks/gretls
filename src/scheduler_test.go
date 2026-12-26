package main

import (
	"net"
	"testing"
	"time"
)

func mkTestTunnel(n int) (*tunnel, []*link) {
	c := &config{ID: "1", Mode: "client", PSK: "x", MTU: 1500, Conns: n}
	t := newTunnel(c, "h")
	var ls []*link
	for i := 0; i < n; i++ {
		a, _ := net.Pipe()
		l := newLink(t, a)
		t.pool.add(l)
		ls = append(ls, l)
	}
	return t, ls
}

func TestPickBestByRTTAndQueue(t *testing.T) {
	tn, ls := mkTestTunnel(3)
	ls[0].rttEWMA.Store(int64(200 * time.Millisecond))
	ls[1].rttEWMA.Store(int64(40 * time.Millisecond))
	ls[2].rttEWMA.Store(int64(80 * time.Millisecond))
	if got := tn.pool.pickBest(12345); got != ls[1] {
		t.Fatal("lowest RTT link not picked")
	}
	// fill the fast link's queue: score must rise above the 80ms link
	for i := 0; i < 400; i++ {
		ls[1].out <- pkt{}
	}
	if got := tn.pool.pickBest(12345); got != ls[2] {
		t.Fatal("queued link not avoided")
	}
	// unknown RTT (100ms assumed) loses to a measured 80ms link
	tn2, ls2 := mkTestTunnel(2)
	ls2[1].rttEWMA.Store(int64(80 * time.Millisecond))
	if got := tn2.pool.pickBest(7); got != ls2[1] {
		t.Fatal("measured link should beat unknown-RTT link")
	}
}

func TestFlowPinningAndFlowletRebalance(t *testing.T) {
	tn, ls := mkTestTunnel(2)
	ls[0].rttEWMA.Store(int64(30 * time.Millisecond))
	ls[1].rttEWMA.Store(int64(90 * time.Millisecond))
	now := time.Now().UnixNano()
	first := tn.pickFlow(42, now)
	if first != ls[0] {
		t.Fatal("flow not placed on best link")
	}
	// link 0 becomes slow, but the active flow stays pinned (no reordering)
	ls[0].rttEWMA.Store(int64(500 * time.Millisecond))
	if got := tn.pickFlow(42, now+int64(time.Second)); got != ls[0] {
		t.Fatal("active flow was moved")
	}
	// after an idle gap the flowlet rebalances to the now-better link
	if got := tn.pickFlow(42, now+int64(5*time.Second)); got != ls[1] {
		t.Fatal("idle flowlet was not rebalanced")
	}
	// unhealthy pinned link is abandoned immediately
	ls[1].draining.Store(true)
	if got := tn.pickFlow(42, now+int64(6*time.Second)); got != ls[0] {
		t.Fatal("flow stayed on draining link")
	}
}

func TestNoteRTT(t *testing.T) {
	_, ls := mkTestTunnel(1)
	ls[0].noteRTT(100 * time.Millisecond)
	if ls[0].rttEWMA.Load() != int64(100*time.Millisecond) {
		t.Fatal("first RTT sample not stored")
	}
	ls[0].noteRTT(200 * time.Millisecond)
	if got := time.Duration(ls[0].rttEWMA.Load()); got != 125*time.Millisecond {
		t.Fatalf("EWMA = %v, want 125ms", got)
	}
	avg, min, per := ls[0].t.pool.rttStats()
	if avg != 125 || min != 125 || len(per) != 1 || per[0] != 125 {
		t.Fatalf("rttStats = %d %d %v", avg, min, per)
	}
}
