package main

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

func TestNativeAdapterRoundTrip(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		luid, err := interfaceLUID(uint32(iface.Index))
		if err != nil {
			continue
		}
		id, err := adapterGUID(luid)
		if err != nil {
			t.Fatal(err)
		}
		idx, again, err := originalAdapter(id)
		if err != nil || int(idx) != iface.Index || again != luid {
			t.Fatalf("adapter mismatch %d %d %v", idx, again, err)
		}
		if checkAdapter(windows.GUID{}, idx, luid) == nil {
			t.Fatal("accepted a recycled interface")
		}
		return
	}
	t.Skip("no up non-loopback adapter")
}

func TestRepeatedReindexRequiresSameVerifiedAdapter(t *testing.T) {
	w := tunWatcher{index: 17, luid: 99, plan: globalPlan{Interface: 17, Client: "registered"}}
	for i := uint32(18); i < 118; i++ {
		refusal := errors.New("identity or route mismatch")
		if !errors.Is(w.rebindOriginal(i, 99, func() error { return refusal }), refusal) || w.index == i || w.plan.Interface == i {
			t.Fatal("moved to an unverified interface")
		}
		if err := w.rebindOriginal(i, 99, func() error { return nil }); err != nil || w.index != i || w.plan.Interface != i || w.luid != 99 {
			t.Fatalf("same adapter not recovered on iteration %d: %v", i, err)
		}
	}
}

func TestRecoveryOnlyReinstatesMissingFilters(t *testing.T) {
	plan := globalPlan{Mode: "tun", Strict: true, Client: `C:\test\v2rayN.exe`, Peers: []globalPeer{
		{netip.MustParseAddr("192.0.2.7"), 443, `C:\test\xray.exe`, ""},
		{netip.MustParseAddr("2001:db8::1"), 443, `C:\test\xray.exe`, ""},
	}}
	rules, err := globalRules(plan, 99, func(path string) (string, error) { return path, nil })
	if err != nil {
		t.Fatal(err)
	}
	status := response{ProcessBound: true, InterfaceLUID: 99}
	if !activePermits(rules, status) {
		t.Fatal("missing active permits")
	}
	for _, r := range rules {
		if !r.Persistent && r.Weight == 90 {
			r.Disabled = true
			if activePermits(rules, status) {
				t.Fatal("incomplete tunnel shown as ready")
			}
			r.Disabled = false
		}
	}
	active := map[wf.RuleID]*wf.Rule{}
	var expected []*wf.Rule
	for _, r := range rules {
		if !r.Persistent {
			expected = append(expected, r)
			active[r.ID] = r
		}
	}
	read := func(id wf.RuleID) (*wf.Rule, error) { return active[id], nil }
	failure := errors.New("cannot verify")
	if missing, err := missingPermits(expected, func(wf.RuleID) (*wf.Rule, error) { return nil, failure }); !errors.Is(err, failure) || missing != nil {
		t.Fatal("treated a failed read as a deletion")
	}
	success := func() error { return nil }
	for i := 0; i < 200; i++ {
		r := expected[i%len(expected)]
		changed := *r
		changed.Disabled = true
		active[r.ID] = &changed
		if _, err := missingPermits(expected, read); err == nil {
			t.Fatal("ignored a conflicting permit")
		}
		delete(active, r.ID)
		missing, err := missingPermits(expected, read)
		if err != nil || len(missing) != 1 || missing[0] != r {
			t.Fatal("incorrect delta")
		}
		if repairMissing(expected, missing, read, func() error { return failure }, func([]*wf.Rule) error { t.Fatal("invalid policy opened"); return nil }) == nil {
			t.Fatal("missing base accepted")
		}
		if repairMissing(expected, missing, read, success, func([]*wf.Rule) error { return nil }) == nil {
			t.Fatal("missing readback accepted")
		}
		if err := repairMissing(expected, missing, read, success, func(add []*wf.Rule) error {
			for _, p := range add {
				if p != r || p.Persistent {
					t.Fatal("changed the enrollment")
				}
				active[p.ID] = p
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGuardWaitDoesNotAttemptEarlyRecovery(t *testing.T) {
	now := time.Now()
	w := tunWatcher{interrupted: now, nextRetry: now.Add(time.Second)}
	for step := 0; step < 4; step++ {
		w.tick(now.Add(time.Duration(step) * 250 * time.Millisecond))
	}
	if w.session != nil || !w.nextRetry.Equal(now.Add(time.Second)) {
		t.Fatal("recovery ignored retry interval")
	}
}
