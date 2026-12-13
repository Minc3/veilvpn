package ratelimit

import (
	"net/netip"
	"testing"
	"time"
)

func TestIPLimiterAndConnTracker(t *testing.T) {
	lim := NewIPLimiter(60, 3, 100)
	ip := netip.MustParseAddr("203.0.113.10")
	now := time.Unix(1770000000, 0)

	for i := 0; i < 3; i++ {
		if !lim.Allow(ip, now) {
			t.Fatalf("expected burst token %d to be allowed", i)
		}
	}
	if lim.Allow(ip, now) {
		t.Fatal("expected 4th immediate request to be rate-limited")
	}
	if !lim.Allow(ip, now.Add(2*time.Second)) {
		t.Fatal("expected refilled token after 2s to be allowed")
	}

	tr := NewConnTracker(4, 2)
	if !tr.Acquire(ip) || !tr.Acquire(ip) {
		t.Fatal("expected 2 connections per IP to succeed")
	}
	if tr.Acquire(ip) {
		t.Fatal("expected 3rd connection from same IP to fail")
	}
	tr.Release(ip)
	if !tr.Acquire(ip) {
		t.Fatal("expected connection after release to succeed")
	}

	// IPv6 /64 normalization: distinct host addresses within the same /64 must share one bucket
	v6a := netip.MustParseAddr("2001:db8:abcd:1234::1")
	v6b := netip.MustParseAddr("2001:db8:abcd:1234::2")
	v6c := netip.MustParseAddr("2001:db8:abcd:1234:ffff:ffff:ffff:ffff")
	lim6 := NewIPLimiter(60, 2, 100)
	if !lim6.Allow(v6a, now) || !lim6.Allow(v6b, now) {
		t.Fatal("expected first 2 requests in /64 to succeed")
	}
	if lim6.Allow(v6c, now) {
		t.Fatal("expected 3rd request from different host in same IPv6 /64 to be rate-limited")
	}
}
