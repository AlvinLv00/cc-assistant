package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

func TestFirstHopRecoversWhileTunnelDNSIsOffline(t *testing.T) {
	old := globalPeer{netip.MustParseAddr("8.8.8.8"), 443, `C:\test\xray.exe`, "front.example"}
	next := netip.MustParseAddr("1.1.1.1")
	calls := 0
	offline := func(context.Context, string, string) ([]netip.Addr, error) { return nil, context.DeadlineExceeded }
	recovered := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		calls++
		if host != old.Hostname {
			t.Fatalf("unexpected lookup %q", host)
		}
		return []netip.Addr{next}, nil
	}
	result, fallback := refreshedUpstreams([]globalPeer{old}, offline, recovered)
	if !fallback || calls != 1 || len(result) != 1 || result[0].Address != next || result[0].Core != old.Core || result[0].Port != old.Port {
		t.Fatal("registered upstream did not recover", result)
	}
	if result, fallback = refreshedUpstreams([]globalPeer{old}, recovered, offline); fallback || len(result) != 1 {
		t.Fatal("healthy DNS incorrectly triggered recovery")
	}
	next = netip.MustParseAddr("192.168.1.5")
	if result, _ = refreshedUpstreams([]globalPeer{old}, offline, recovered); len(result) != 0 {
		t.Fatal("private answer accepted")
	}
}

// Opt-in Windows check with the same physical adapter inventory as the UI.
func TestLANFirstHopRecoveryOnWindows(t *testing.T) {
	host := os.Getenv("CC_TEST_FRONT_HOST")
	if host == "" {
		t.Skip("requires an enrolled hostname and local LAN DNS")
	}
	var w tunWatcher
	if err := json.Unmarshal([]byte(os.Getenv("CC_TEST_LAN_ROUTES")), &w.plan.Local); err != nil {
		t.Fatal(err)
	}
	for i := range w.plan.Local {
		route := &w.plan.Local[i]
		var err error
		route.luid, err = interfaceLUID(route.Interface)
		if err != nil {
			t.Fatal(err)
		}
	}
	old := globalPeer{netip.MustParseAddr("1.1.1.1"), 443, `C:\test\xray.exe`, host}
	fail := func(context.Context, string, string) ([]netip.Addr, error) { return nil, context.DeadlineExceeded }
	peers, usedLAN := refreshedUpstreams([]globalPeer{old}, fail, w.lookupFirstHopLAN)
	if !usedLAN || len(peers) == 0 {
		t.Fatal("LAN DNS did not restore registered public endpoints")
	}
	for _, p := range peers {
		if p.Hostname != host || p.Port != old.Port || p.Core != old.Core {
			t.Fatal("changed permit scope")
		}
	}
	t.Logf("recovered %d public first-hop endpoints via registered LAN DNS", len(peers))
	if os.Getenv("CC_TEST_FRONT_WFP") == "1" {
		testFirstHopTraffic(t, host, peers, w.lookupFirstHopLAN)
	}
}

// Only this test executable's connection to the selected TLS endpoint is
// blocked. A dynamic engine session removes all test filters on exit.
func testFirstHopTraffic(t *testing.T, host string, peers []globalPeer, lan peerLookup) {
	dial := func(ip netip.Addr) error {
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &tls.Config{ServerName: host}}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		c, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(ip, 443).String())
		if err == nil {
			c.Close()
		}
		return err
	}
	var selected globalPeer
	for _, p := range peers {
		if p.Address.Is4() && dial(p.Address) == nil {
			selected = p
			break
		}
	}
	if !selected.Address.IsValid() {
		t.Fatal("could not establish baseline TLS to the registered front")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selected.Core = exe
	id, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	testLayer := wf.SublayerID(id)
	session, err := wf.New(&wf.Options{Name: "CC bootstrap integration test", Dynamic: true})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.AddSublayer(&wf.Sublayer{ID: testLayer, Name: "CC bootstrap test", Weight: 65520}); err != nil {
		t.Fatal(err)
	}
	permit := func(peers []globalPeer) *wf.Rule {
		rules, err := globalRules(globalPlan{Mode: "tun", Strict: true, Peers: peers}, 99, wf.AppID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.Layer == layers[0] && len(r.Conditions) == 4 && r.Conditions[0].Value == selected.Address {
				r.ID = ruleID(id.String()+"/permit", 0)
				r.Sublayer = testLayer
				return r
			}
		}
		t.Fatal("recovery did not resolve the tested destination")
		return nil
	}
	deny := *permit([]globalPeer{selected})
	deny.ID, deny.Weight, deny.Action, deny.HardAction = ruleID(id.String()+"/deny", 0), 1, wf.ActionBlock, true
	if err := session.AddRule(&deny); err != nil {
		t.Fatal(err)
	}
	if err := dial(selected.Address); !errors.Is(err, windows.WSAEACCES) {
		t.Fatalf("expected WFP access denial, got %v", err)
	}
	old := selected
	old.Address = netip.MustParseAddr("192.0.2.1")
	fail := func(context.Context, string, string) ([]netip.Addr, error) { return nil, context.DeadlineExceeded }
	replacements, usedLAN := refreshedUpstreams([]globalPeer{old}, fail, lan)
	if !usedLAN {
		t.Fatal("no bootstrap recovery")
	}
	rule := permit(replacements)
	if err := session.AddRule(rule); err != nil {
		t.Fatal(err)
	}
	if err := dial(selected.Address); err != nil {
		t.Fatalf("TLS still blocked after recovery: %v", err)
	}
	if err := session.DeleteRule(rule.ID); err != nil {
		t.Fatal(err)
	}
	if err := dial(selected.Address); !errors.Is(err, windows.WSAEACCES) {
		t.Fatalf("baseline block was lost: %v", err)
	}
	t.Log("WFP denied new TCP, LAN DNS resolved the enrolled endpoint, TLS recovered, withdrawing the permit blocked TCP again")
}
