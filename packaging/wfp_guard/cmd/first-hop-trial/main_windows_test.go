package main

import (
	"cc-assistant/wfp-guard/internal/guardid"
	"github.com/tailscale/wf"
	"net/netip"
	"testing"
)

func TestRequiresExactDualCorePermit(t *testing.T) {
	rule := func(app, address string, port uint16, proto uint8) *wf.Rule {
		return &wf.Rule{Sublayer: guardid.Global, Layer: wf.LayerALEAuthConnectV4, Name: "CC Assistant TUN Upstream", Action: wf.ActionPermit, Conditions: []*wf.Match{
			{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: app},
			{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: netip.MustParseAddr(address)},
			{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: port},
			{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: proto},
		}}
	}
	x := rule("xray.exe", "8.8.4.4", 443, 6)
	for _, other := range []*wf.Rule{rule("other.exe", "8.8.4.4", 443, 6), rule("sing-box.exe", "8.8.4.4", 8443, 6), rule("sing-box.exe", "8.8.4.4", 443, 17), rule("sing-box.exe", "9.9.9.9", 443, 6)} {
		if len(addresses([]*wf.Rule{x, other})) != 0 {
			t.Fatal("accepted incomplete permit pair")
		}
	}
	ok := rule("sing-box.exe", "8.8.4.4", 443, 6)
	if got := addresses([]*wf.Rule{x, ok}); len(got) != 1 || got[0] != "8.8.4.4" {
		t.Fatal(got)
	}
	ok.Disabled = true
	if len(addresses([]*wf.Rule{x, ok})) != 0 {
		t.Fatal("trusted a disabled permit")
	}
}
