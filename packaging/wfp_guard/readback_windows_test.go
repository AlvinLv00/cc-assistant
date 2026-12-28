package main

import (
	"errors"
	"flag"
	"net/netip"
	"os"
	"testing"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

func TestGlobalReadbackReportsEnumerationFailure(t *testing.T) {
	failure := errors.New("unavailable")
	_, _, err := globalFilters(func() ([]*wf.Rule, error) { return nil, failure })
	if !errors.Is(err, failure) {
		t.Fatalf("expected unreadable WFP snapshot, got %v", err)
	}
}

func TestWindowsMissingFilterLookup(t *testing.T) {
	session, err := wf.New(&wf.Options{Name: "CC Assistant lookup test"})
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip("WFP enumeration requires elevation")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	id, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	got, err := session.Rule(wf.RuleID(id))
	if err != nil || got != nil {
		t.Fatalf("unused rule key: got %v, error %v", got, err)
	}
}

var checkLocalWFP = flag.Bool("verify-transaction", false, "read back test filters inside an aborted transaction")

// Opt-in administrator integration test. All test objects are created inside
// a transaction that always aborts; the policy never processes live traffic.
func TestWindowsPolicyReadbackTransaction(t *testing.T) {
	if !*checkLocalWFP && os.Getenv("CC_TEST_WFP_READBACK") != "1" {
		t.Skip("requires an elevated Windows test session")
	}
	session, err := wf.New(&wf.Options{Name: "CC Assistant readback test"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	id, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	isolated := wf.SublayerID(id)
	plan := globalPlan{Mode: "tun", Strict: true, Interface: 4, Client: `C:\test\v2rayN.exe`,
		Peers: []globalPeer{{Address: netip.MustParseAddr("192.0.2.1"), Port: 443, Core: `C:\test\xray.exe`}}}
	const luid = 99
	rules, err := globalRules(plan, luid, func(path string) (string, error) { return path, nil })
	if err != nil {
		t.Fatal(err)
	}
	abort := errors.New("verified; abort test transaction")
	err = session.ChangeRules(nil, nil, func() error {
		if err := session.AddSublayer(&wf.Sublayer{ID: isolated, Name: "Readback test", Persistent: true}); err != nil {
			return err
		}
		originals := make(map[wf.RuleID]wf.RuleID)
		for _, rule := range rules {
			if !rule.Persistent {
				// Test the exact native round trip, without committing any policy.
				rule.ID, rule.Sublayer = ruleID(id.String()+rule.ID.String(), 0), isolated
				got, err := session.Rule(rule.ID)
				if err != nil || got != nil {
					return errors.Join(err, errors.New("expected an unused rule key"))
				}
				if err = session.AddRule(rule); err != nil {
					return err
				}
				got, err = session.Rule(rule.ID)
				if err != nil || got == nil || got.Sublayer != isolated {
					return errors.Join(err, errors.New("missing dynamic filter"))
				}
				got.Sublayer, rule.Sublayer = globalSublayer, globalSublayer
				if absent, err := missingPermits([]*wf.Rule{rule}, func(wf.RuleID) (*wf.Rule, error) { return got, nil }); err != nil || len(absent) != 0 {
					return errors.Join(err, errors.New("wrong dynamic filter"))
				}
				continue
			}
			key := ruleID(id.String()+rule.ID.String(), 0)
			originals[key] = rule.ID
			rule.ID, rule.Sublayer = key, isolated
			if err := session.AddRule(rule); err != nil {
				return err
			}
		}
		all, err := session.Rules()
		if err != nil {
			return err
		}
		var readback []*wf.Rule
		for _, rule := range all {
			if rule.Sublayer == isolated && rule.Persistent {
				if rule.KernelID == 0 {
					return errors.New("missing Windows filter ID")
				}
				rule.ID = originals[rule.ID]
				readback = append(readback, rule)
			}
		}
		status := globalStatus(readback)
		if status.Count != len(originals) || status.Mode != plan.Mode || !status.ProcessBound || !status.Strict || status.InterfaceLUID != luid {
			return errors.New("native readback did not match the process-bound policy")
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	layers, err := session.Sublayers()
	if err != nil {
		t.Fatal(err)
	}
	for _, layer := range layers {
		if layer.ID == isolated {
			t.Fatal("test policy remained after transaction abort")
		}
	}
}
