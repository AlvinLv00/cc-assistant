package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/wf"
)

func TestFixedFirstHopReadbackNeedsBothWindowsLayers(t *testing.T) {
	plan := globalPlan{Mode: "tun", Interface: 4, Strict: true, Client: `C:\client\v2rayN.exe`,
		Peers: []globalPeer{{Address: netip.MustParseAddr("8.8.4.4"), Core: `C:\client\xray.exe`, Port: 443}}}
	rules, err := globalRules(plan, 99, func(path string) (string, error) { return path, nil })
	if err != nil {
		t.Fatal(err)
	}
	var tunnel, socket, packet []*wf.Rule
	for _, r := range rules {
		if r.Persistent {
			continue
		}
		switch {
		case strings.HasSuffix(r.Description, "/tunnel"):
			tunnel = append(tunnel, r)
		case r.Layer == layers[0]:
			socket = append(socket, r)
		case r.Layer == packetLayers[0]:
			packet = append(packet, r)
		}
	}
	if len(tunnel) != 4 || len(socket) != 1 || len(packet) != 1 {
		t.Fatal("unexpected fixed first-hop fixture")
	}
	if !hasUpstreamPath(rules) || hasUpstreamPath(tunnel) || hasUpstreamPath(socket) || hasUpstreamPath(packet) {
		t.Fatal("upstream status must require socket and packet permits for the same first hop")
	}
	packet[0].Disabled = true
	if hasUpstreamPath(rules) {
		t.Fatal("disabled packet permit reported as active")
	}
	packet[0].Disabled = false
	packet[0].Conditions[0].Value = netip.MustParseAddr("1.1.1.1")
	if hasUpstreamPath(rules) {
		t.Fatal("packet permit for a different destination reported as active")
	}
}

func TestDNSRotationKeepsCommonFilters(t *testing.T) {
	a := &wf.Rule{ID: ruleID("a", 0)}
	b := &wf.Rule{ID: ruleID("b", 0)}
	c := &wf.Rule{ID: ruleID("c", 0)}
	add, remove := upstreamDelta([]*wf.Rule{a, b}, []*wf.Rule{b, c})
	if len(add) != 1 || add[0] != c || len(remove) != 1 || remove[0] != a.ID {
		t.Fatalf("unexpected delta %v %v", add, remove)
	}
	add, remove = upstreamDelta([]*wf.Rule{b, a}, []*wf.Rule{a, b})
	if len(add)+len(remove) != 0 {
		t.Fatal("answer reordering caused filter churn")
	}
}

func TestRebindReplacesOnlyTunnelMarkers(t *testing.T) {
	plan := globalPlan{Mode: "tun", Strict: true, Client: `C:\proxy\v2rayN.exe`, Peers: []globalPeer{
		{netip.MustParseAddr("8.8.4.4"), 443, `C:\proxy\xray.exe`, ""},
	}}
	rules, err := globalRules(plan, 99, func(string) (string, error) { return "core", nil })
	if err != nil {
		t.Fatal(err)
	}
	var installed []*wf.Rule
	for _, rule := range rules {
		if rule.Persistent {
			installed = append(installed, rule)
		}
	}
	replacements, err := tunnelRebindRules(installed, 100)
	if err != nil || len(replacements) != 4 {
		t.Fatalf("unexpected replacement: %v, %v", len(replacements), err)
	}
	byID := map[wf.RuleID]*wf.Rule{}
	for _, rule := range replacements {
		if rule.Action != wf.ActionBlock || !rule.HardAction || !rule.Persistent ||
			rule.Conditions[0].Value != uint64(100) || !strings.HasSuffix(rule.Description, "/client-exit-block") {
			t.Fatalf("unexpected marker %+v", rule)
		}
		byID[rule.ID] = rule
	}
	for i, rule := range installed {
		if replacement := byID[rule.ID]; replacement != nil {
			if rule.Conditions[0].Value != uint64(99) {
				t.Fatal("mutated a live marker before the replacement")
			}
			installed[i] = replacement
			delete(byID, rule.ID)
		}
	}
	if status := globalStatus(installed); !status.ProcessBound || status.InterfaceLUID != 100 || len(byID) != 0 {
		t.Fatalf("rebound rules failed readback: %+v", status)
	}
	if _, err := tunnelRebindRules(installed[1:], 101); err == nil {
		t.Fatal("accepted an incomplete policy")
	}
}

func TestInstallDropEvidenceOnlyUsesNewEventsFromAssistantFilters(t *testing.T) {
	now := time.Now()
	peer := netip.MustParseAddrPort("8.8.4.4:443")
	dns := netip.MustParseAddrPort("1.0.0.1:53")
	rules := []*wf.Rule{{KernelID: 42, Action: wf.ActionBlock}, {KernelID: 50, Action: wf.ActionPermit}}
	events := []*wf.DropEvent{
		{FilterID: 42, Timestamp: now.Add(-time.Second), RemoteAddr: dns},
		{FilterID: 50, Timestamp: now, RemoteAddr: dns},
		{FilterID: 30, Timestamp: now, RemoteAddr: dns},
		{FilterID: 42, Timestamp: now, RemoteAddr: peer},
	}
	peers := []globalPeer{{Address: peer.Addr(), Port: peer.Port()}}
	unclassified := []*wf.DropEvent{{FilterID: 42, Timestamp: now, RemoteAddr: netip.MustParseAddrPort("9.9.9.9:443")}}
	if guardDropEvidence(rules, unclassified, nil, "", now) == "" {
		t.Fatal("lost a confirmed block by our filter")
	}
	if got := guardDropEvidence(rules, events, peers, "", now); got != "代理第一跳" {
		t.Fatalf("unexpected post-install evidence: %q", got)
	}
	events = append(events, &wf.DropEvent{FilterID: 42, Timestamp: now, AppID: "core",
		RemoteAddr: netip.MustParseAddrPort("9.9.9.9:443")})
	if got := guardDropEvidence(rules, events, nil, "CORE", now); got != "Xray 公网连接" {
		t.Fatalf("unexpected live guard evidence: %q", got)
	}
}

func TestInstalledTUNRequiresLocalTopologyAfterRuleReadback(t *testing.T) {
	plan := globalPlan{Mode: "tun", Strict: true, Interface: 14}
	status := response{Mode: "tun", Strict: true, Count: 5, InterfaceLUID: 99, Watching: true, Upstream: true}
	topologyError := errors.New("interface changed")
	var calls int
	probe := func(index uint32, luid uint64) error {
		calls++
		if index != 14 || luid != 99 {
			t.Fatalf("probe used the wrong TUN: %d / %d", index, luid)
		}
		return topologyError
	}
	if err := verifyInstalledPolicy(plan, status, 5, probe); !errors.Is(err, topologyError) || calls != 1 {
		t.Fatalf("initial TUN install did not require a live result: %v, calls=%d", err, calls)
	}
	status.Upstream = false
	if err := verifyInstalledPolicy(plan, status, 5, probe); err == nil || calls != 1 {
		t.Fatalf("TUN with missing upstream permissions reached topology check: %v, calls=%d", err, calls)
	}
	if err := verifyInstalledPolicy(globalPlan{Mode: "lock"}, response{Mode: "lock", Count: 5}, 5, probe); err != nil || calls != 1 {
		t.Fatalf("manual lock should not require Internet access: %v, calls=%d", err, calls)
	}
}

func TestTUNTrialEnforcesSameRulesWithoutPersistentBlocks(t *testing.T) {
	plan := globalPlan{Mode: "tun", Interface: 4, Strict: true, Peers: []globalPeer{
		{netip.MustParseAddr("8.8.4.4"), 443, `C:\proxy\xray.exe`, ""},
	}}
	rules, err := globalRules(plan, 99, func(string) (string, error) { return "core", nil })
	if err != nil {
		t.Fatal(err)
	}
	var base []*wf.Rule
	for _, rule := range rules {
		if rule.Persistent {
			base = append(base, rule)
		}
	}
	trial := trialTUNRules(base)
	if len(trial) != len(base) {
		t.Fatal("trial omitted filtering rules")
	}
	for i, rule := range trial {
		if rule.Persistent || rule.ID == base[i].ID || !base[i].Persistent || rule.Name == base[i].Name {
			t.Fatalf("trial rule can survive its session or conflict with the installed policy: %+v", rule)
		}
		original := *base[i]
		original.Persistent, original.ID, original.Name = rule.Persistent, rule.ID, rule.Name
		if !reflect.DeepEqual(&original, rule) {
			t.Fatalf("trial rule changes filter behavior: %+v", rule)
		}
	}
}

func plannedAction(rules []*wf.Rule, layer wf.LayerID, destination string, iface uint64, app string, port uint16, protocol uint8) wf.Action {
	address := netip.MustParseAddr(destination)
	var weight uint64
	action := wf.ActionBlock
	for _, rule := range rules {
		if rule.Layer != layer || rule.Weight <= weight {
			continue
		}
		matches := true
		for _, condition := range rule.Conditions {
			switch v := condition.Value.(type) {
			case netip.Prefix:
				matches = matches && v.Contains(address)
			case netip.Addr:
				matches = matches && v == address
			case uint64:
				matches = matches && v == iface
			case string:
				matches = matches && v == app
			case uint16:
				matches = matches && v == port
			case uint8:
				matches = matches && v == protocol
			default:
				panic("unexpected rule condition")
			}
		}
		if matches {
			action, weight = rule.Action, rule.Weight
		}
	}
	return action
}

func TestGlobalLockPreservesLocalNetworks(t *testing.T) {
	plan := globalPlan{Mode: "lock", Local: []localRoute{
		{Prefix: netip.MustParsePrefix("100.64.5.0/24"), Interface: 3, luid: 7},
		{Prefix: netip.MustParsePrefix("2001:db8:4::/64"), Interface: 3, luid: 7},
	}}
	rules, err := globalRules(plan, 0, nil)
	if err != nil || globalStatus(rules).Mode != "lock" {
		t.Fatalf("invalid lock plan: %v", err)
	}
	for _, test := range []struct {
		address string
		iface   uint64
		allow   bool
	}{
		{"127.0.0.1", 0, true}, {"192.168.1.10", 7, true}, {"224.0.0.251", 7, true},
		{"169.254.1.1", 7, true}, {"255.255.255.255", 7, true}, {"100.64.5.2", 7, true},
		{"100.64.5.2", 8, false}, {"100.64.6.2", 7, false}, {"8.8.8.8", 7, false},
		{"::1", 0, true}, {"fd00::10", 7, true}, {"fe80::1", 7, true}, {"ff02::fb", 7, true},
		{"2001:db8:4::2", 7, true}, {"2001:db8:4::2", 8, false}, {"2606:4700:4700::1111", 7, false},
	} {
		family := 0
		if strings.Contains(test.address, ":") {
			family = 1
		}
		for _, layer := range []wf.LayerID{layers[family], packetLayers[family]} {
			if permitted := plannedAction(rules, layer, test.address, test.iface, "", 443, 6) == wf.ActionPermit; permitted != test.allow {
				t.Errorf("unexpected decision for %s on %s", test.address, layer)
			}
		}
	}
	if report := globalStatus(rules[1:]); report.Mode != "incomplete" {
		t.Errorf("missing LAN exception was not reported: %+v", report)
	}
	plan.Local[0].Prefix = netip.MustParsePrefix("0.0.0.0/0")
	if _, err := globalRules(plan, 0, nil); err == nil {
		t.Fatal("accepted a default route as an on-link network")
	}
}

func TestGlobalTUNDoesNotPermitPhysicalFallback(t *testing.T) {
	plan := globalPlan{Mode: "tun", Interface: 4,
		Peers: []globalPeer{{netip.MustParseAddr("1.2.3.4"), 443, `C:\proxy\xray.exe`, ""}}}
	rules, err := globalRules(plan, 99, func(string) (string, error) { return "verified-core", nil })
	if err != nil || globalStatus(rules).Mode != "tun" {
		t.Fatalf("invalid TUN plan: %v", err)
	}
	for _, test := range []struct {
		layer   wf.LayerID
		address string
		iface   uint64
		app     string
		port    uint16
		proto   uint8
		allow   bool
	}{
		{layers[0], "8.8.8.8", 99, "", 443, 6, true},
		{packetLayers[0], "8.8.8.8", 3, "", 443, 6, false},
		{packetLayers[1], "2606:4700:4700::1111", 3, "", 443, 17, false},
		{layers[0], "1.2.3.4", 3, "verified-core", 443, 6, true},
		{layers[0], "1.2.3.4", 3, "other-app", 443, 6, false},
		{layers[0], "1.2.3.4", 3, "verified-core", 80, 6, false},
		{layers[0], "1.2.3.4", 3, "verified-core", 443, 17, false},
		{layers[0], "9.9.9.9", 3, "verified-core", 443, 6, false},
	} {
		if permitted := plannedAction(rules, test.layer, test.address, test.iface, test.app, test.port, test.proto) == wf.ActionPermit; permitted != test.allow {
			t.Errorf("unexpected decision: %+v", test)
		}
	}
}

func TestSidecarCanReconnectOnlyToRegisteredFirstHop(t *testing.T) {
	const core = `C:\client\bin\Xray\xray.exe`
	const sidecar = `C:\client\bin\sing_box\sing-box.exe`
	plan := globalPlan{Mode: "tun", Interface: 13, Strict: true, Sidecar: sidecar,
		Peers: []globalPeer{{Address: netip.MustParseAddr("8.8.4.4"), Port: 443, Core: core}}}
	rules, err := globalRules(plan, 99, func(path string) (string, error) { return path, nil })
	if err != nil {
		t.Fatal(err)
	}
	var base []*wf.Rule
	for _, r := range rules {
		if r.Persistent {
			base = append(base, r)
		}
	}
	for _, c := range []struct {
		app, ip string
		port    uint16
		proto   uint8
		allow   bool
	}{
		{core, "8.8.4.4", 443, 6, true}, {sidecar, "8.8.4.4", 443, 6, true},
		{sidecar, "8.8.4.4", 80, 6, false}, {sidecar, "8.8.4.4", 443, 17, false},
		{sidecar, "9.9.9.9", 443, 6, false}, {`C:\other\sing-box.exe`, "8.8.4.4", 443, 6, false},
	} {
		if got := plannedAction(rules, layers[0], c.ip, 4, c.app, c.port, c.proto); (got == wf.ActionPermit) != c.allow {
			t.Errorf("unexpected active decision %+v", c)
		}
		if plannedAction(base, layers[0], c.ip, 4, c.app, c.port, c.proto) != wf.ActionBlock {
			t.Errorf("permit persisted after TUN loss %+v", c)
		}
	}
}

func TestStrictTUNRemovesUpstreamAndRetainsLAN(t *testing.T) {
	plan := globalPlan{Mode: "tun", Interface: 4, Strict: true, Peers: []globalPeer{
		{netip.MustParseAddr("8.8.4.4"), 443, `C:\proxy\xray.exe`, ""},
		{netip.MustParseAddr("2606:4700:4700::1001"), 443, `C:\proxy\xray.exe`, ""},
	}}
	all, err := globalRules(plan, 99, func(string) (string, error) { return "core", nil })
	if err != nil {
		t.Fatal(err)
	}
	var persistent []*wf.Rule
	for _, rule := range all {
		if rule.Persistent {
			persistent = append(persistent, rule)
		} else if rule.Name != tunUpstreamLabel {
			t.Fatalf("unexpected dynamic rule: %s", rule.Name)
		}
	}
	if report := globalStatus(persistent); report.Mode != "tun" || !report.Strict {
		t.Fatalf("invalid strict readback: %+v", report)
	}
	for family, peer := range plan.Peers {
		for _, layer := range []wf.LayerID{layers[family], packetLayers[family]} {
			if plannedAction(all, layer, peer.Address.String(), 3, "core", 443, 6) != wf.ActionPermit ||
				plannedAction(persistent, layer, peer.Address.String(), 3, "core", 443, 6) != wf.ActionBlock {
				t.Errorf("the upstream exception did not expire on %s", layer)
			}
		}
	}
	if plannedAction(persistent, layers[0], "192.168.1.20", 3, "", 443, 6) != wf.ActionPermit ||
		plannedAction(persistent, packetLayers[1], "fe80::1", 3, "", 443, 6) != wf.ActionPermit {
		t.Fatal("withdrawing upstream permits blocked LAN")
	}
}

func TestTunnelSamplesValidateEndpointResponses(t *testing.T) {
	if !validTrace([]byte("ip=8.8.4.4\n")) ||
		validTrace([]byte("ip=192.168.1.10\n")) ||
		validTrace([]byte("<html>ip=8.8.4.4</html>")) {
		t.Fatal("Cloudflare trace validation failed")
	}
	if !validDNSAnswer([]byte(`{"Status":0,"Answer":[{"type":1,"data":"8.8.4.4"}]}`)) ||
		validDNSAnswer([]byte(`{"Status":2,"Answer":[{"type":1,"data":"8.8.4.4"}]}`)) ||
		validDNSAnswer([]byte(`{"Answer":[{"type":1,"data":"8.8.4.4"}]}`)) ||
		validDNSAnswer([]byte(`{"Status":0,"Answer":[{"type":1,"data":"127.0.0.1"}]}`)) {
		t.Fatal("Google DNS answer validation failed")
	}
	if !validIPInfoAddress([]byte("8.8.4.4\n")) ||
		validIPInfoAddress([]byte("127.0.0.1")) ||
		validIPInfoAddress([]byte("100.64.0.1")) ||
		validIPInfoAddress([]byte("2001:4860::8888")) ||
		validIPInfoAddress([]byte("<html>8.8.4.4</html>")) {
		t.Fatal("IPinfo IPv4 response validation failed")
	}
}

func TestRenewedHostnameOnlyPermitsRegisteredCoreAndPort(t *testing.T) {
	old := globalPeer{netip.MustParseAddr("8.8.4.4"), 8443, `C:\proxy\xray.exe`, "first.example"}
	pinned := globalPeer{netip.MustParseAddr("8.8.8.8"), 443, old.Core, ""}
	answer := netip.MustParseAddr("1.0.0.1")
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if host != old.Hostname {
			t.Fatalf("resolved a non-enrolled hostname: %s", host)
		}
		return []netip.Addr{answer}, nil
	}
	peers := resolveUpstreams([]globalPeer{old, pinned}, lookup)
	if len(peers) != 2 || peers[1] != pinned || peers[0].Address != answer {
		t.Fatal(peers)
	}
	all, err := globalRules(globalPlan{Mode: "tun", Strict: true, Peers: peers}, 99, func(string) (string, error) { return "xray", nil })
	if err != nil {
		t.Fatal(err)
	}
	if plannedAction(all, layers[0], answer.String(), 3, "xray", 8443, 6) != wf.ActionPermit ||
		plannedAction(all, layers[0], answer.String(), 3, "xray", 443, 6) != wf.ActionBlock ||
		plannedAction(all, layers[0], answer.String(), 3, "browser", 8443, 6) != wf.ActionBlock {
		t.Fatal("renewal changed application or port scope")
	}
	answer = netip.MustParseAddr("198.18.1.1")
	if resolveUpstreams([]globalPeer{old}, lookup) != nil {
		t.Fatal("renewal accepted a fake IP")
	}
}

func TestRotationAfterFiveMinutesRetiresPreviousPeer(t *testing.T) {
	old := globalPeer{netip.MustParseAddr("8.8.8.8"), 443, `C:\proxy\xray.exe`, "front.example"}
	next := old
	next.Address = netip.MustParseAddr("1.1.1.1")
	start := time.Now()
	known := map[globalPeer]time.Time{old: start}
	for elapsed := time.Duration(0); elapsed <= 8*time.Minute; elapsed += 30 * time.Second {
		current := old
		if elapsed >= 5*time.Minute {
			current = next
		}
		var permitted []globalPeer
		permitted, known = peerWindow(known, []globalPeer{current}, start.Add(elapsed))
		if _, ok := known[current]; !ok {
			t.Fatal("current first hop lost", elapsed)
		}
		if elapsed == 5*time.Minute && len(permitted) != 2 {
			t.Fatal("previous transport dropped on rotation")
		}
		if elapsed >= 7*time.Minute && len(permitted) != 1 {
			t.Fatal("old address stayed enrolled")
		}
	}
}

func TestDNSRefreshWhileRegisteredTransportStillConnected(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			address := "127.0.0.1:0"
			if network == "tcp6" {
				address = "[::1]:0"
			}
			listener, err := net.Listen(network, address)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			conn, err := net.Dial(network, listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			remote, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer remote.Close()
			ep := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			old := globalPeer{ep.Addr(), ep.Port(), exe, "front.example"}
			newPeer := old
			newPeer.Address = netip.MustParseAddr("1.1.1.1")
			other := old
			other.Core = "C:\\unregistered\\xray.exe"
			start := time.Now()
			previous := map[globalPeer]time.Time{old: start, other: start}
			now := start.Add(5 * time.Minute)
			current, err := connectedPeerWindow(previous, []globalPeer{newPeer}, now, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := current[old]; !ok {
				t.Fatal("DNS refresh withdrew a registered live connection")
			}
			if _, ok := current[other]; ok {
				t.Fatal("retained an unrelated process")
			}
			if _, ok := current[newPeer]; !ok {
				t.Fatal("new answer missing")
			}
			conn.Close()
			remote.Close()
			current, err = connectedPeerWindow(current, []globalPeer{newPeer}, now.Add(3*time.Minute), "")
			if err != nil || len(current) != 1 {
				t.Fatal("unused first hop retained", current, err)
			}
		})
	}
}

func TestTunnelProbeSelectsOnlyIPv4OnRegisteredInterface(t *testing.T) {
	physical := netip.MustParseAddr("8.8.4.4")
	tunnel := netip.MustParseAddr("1.0.0.1")
	private := netip.MustParseAddr("127.0.0.1")
	ipv6 := netip.MustParseAddr("2001:4860::8888")
	route := func(ip netip.Addr) (uint32, error) {
		if ip == physical {
			return 3, nil
		}
		return 14, nil
	}
	if _, err := selectTunnelProbeAddress([]netip.Addr{physical, private, ipv6}, 14, route); err == nil {
		t.Fatal("probe accepted a physical, loopback, or IPv6 route")
	}
	if got, err := selectTunnelProbeAddress([]netip.Addr{physical, tunnel}, 14, route); err != nil || got != tunnel {
		t.Fatalf("probe address = %v, error = %v", got, err)
	}
}

func TestStrictUpgradeKeepsOldRulesUntilReplacementCanBeInstalled(t *testing.T) {
	plan := globalPlan{Mode: "tun", Interface: 4, Peers: []globalPeer{
		{netip.MustParseAddr("8.8.4.4"), 443, `C:\proxy\xray.exe`, ""},
	}}
	app := func(string) (string, error) { return "core", nil }
	old, err := globalRules(plan, 99, app)
	if err != nil {
		t.Fatal(err)
	}
	plan.Strict = true
	updated, err := globalRules(plan, 101, app)
	if err != nil {
		t.Fatal(err)
	}
	var base []*wf.Rule
	for _, rule := range updated {
		if rule.Persistent {
			base = append(base, rule)
		}
		for _, previous := range old {
			if rule.ID == previous.ID && (!rule.Persistent || rule.Weight != 100) {
				t.Errorf("replacement filter %s cannot coexist with its predecessor", rule.Description)
			}
		}
	}
	report := globalStatus(base)
	if !report.Strict || report.InterfaceLUID != 101 || report.Mode != "tun" {
		t.Fatalf("invalid upgraded rule readback: %+v", report)
	}
}
