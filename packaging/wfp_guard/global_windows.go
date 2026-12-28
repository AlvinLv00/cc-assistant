package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"cc-assistant/wfp-guard/internal/guardid"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

const globalLabel = "CC Assistant Internet Guard"
const globalTrialLabel = "CC Assistant Internet Guard Trial"

var globalSublayer = guardid.Global

var packetLayers = []wf.LayerID{wf.LayerOutboundIPPacketV4, wf.LayerOutboundIPPacketV6}

// The packet layer keeps enforcing the destination policy when routes change.
// Connection-layer rules additionally restrict use of a public upstream to its core executable.
type globalPlan struct {
	Mode      string       `json:"mode"`
	Interface uint32       `json:"interface"`
	Peers     []globalPeer `json:"peers"`
	Local     []localRoute `json:"local"`
	Strict    bool         `json:"strict"`
	Sidecar   string       `json:"sidecar,omitempty"`
	Client    string       `json:"client,omitempty"`
}

type localRoute struct {
	Prefix    netip.Prefix `json:"prefix"`
	Interface uint32       `json:"interface"`
	luid      uint64
}

type globalPeer struct {
	Address  netip.Addr `json:"address"`
	Port     uint16     `json:"port"`
	Core     string     `json:"core"`
	Hostname string     `json:"hostname,omitempty"`
}

var lanNetworks = [][]string{
	{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
		"224.0.0.0/24", "239.255.255.250/32", "255.255.255.255/32"},
	{"::1/128", "fc00::/7", "fe80::/10", "ff02::/16"},
}

func interfaceLUID(index uint32) (uint64, error) {
	if index == 0 {
		return 0, errors.New("an active network interface is required")
	}
	port, err := net.InterfaceByIndex(int(index))
	if err != nil || port.Flags&net.FlagUp == 0 || port.Flags&net.FlagLoopback != 0 {
		return 0, errors.New("network interface is unavailable")
	}
	var luid uint64
	convert := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceIndexToLuid")
	code, _, _ := convert.Call(uintptr(index), uintptr(unsafe.Pointer(&luid)))
	if code != 0 || luid == 0 {
		return 0, fmt.Errorf("ConvertInterfaceIndexToLuid returned %d", code)
	}
	return luid, nil
}

func globalRules(plan globalPlan, luid uint64, appID func(string) (string, error)) ([]*wf.Rule, error) {
	if plan.Mode != "lock" && plan.Mode != "tun" {
		return nil, errors.New("expected an Internet lock or TUN policy")
	}
	if plan.Mode == "tun" && (luid == 0 || len(plan.Peers) == 0 || len(plan.Peers) > 24) {
		return nil, errors.New("TUN policy requires a verified interface and upstream endpoints")
	}
	if plan.Mode == "lock" && (luid != 0 || len(plan.Peers) != 0 || plan.Strict) {
		return nil, errors.New("Internet lock does not accept public endpoint exceptions")
	}
	if len(plan.Local) > 96 {
		return nil, errors.New("too many on-link networks")
	}
	peers := plan.Peers
	if plan.Client != "" && (!plan.Strict || !filepath.IsAbs(plan.Client) || !strings.EqualFold(filepath.Base(plan.Client), "v2rayN.exe")) {
		return nil, errors.New("进程熔断需要登记运行中的 v2rayN 客户端")
	}
	if plan.Sidecar != "" {
		name := strings.ToLower(filepath.Base(plan.Sidecar))
		if !plan.Strict || plan.Mode != "tun" || !filepath.IsAbs(plan.Sidecar) ||
			(name != "sing-box.exe" && name != "sing-box-client.exe") {
			return nil, errors.New("invalid TUN sidecar executable")
		}
		// Keep DNS and packet permits per endpoint. At ALE both owners need the
		// same destination, protocol and port when the TUN relays Xray's dial.
		peers = append([]globalPeer(nil), plan.Peers...)
		for _, peer := range plan.Peers {
			peer.Core = plan.Sidecar
			peers = append(peers, peer)
		}
	}
	for _, local := range plan.Local {
		if local.luid == 0 || local.luid == luid || !local.Prefix.IsValid() || local.Prefix.Bits() == 0 ||
			local.Prefix.Addr().Is4In6() || local.Prefix != local.Prefix.Masked() {
			return nil, errors.New("invalid on-link network")
		}
	}
	eq := func(field wf.FieldID, value any) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: value}
	}
	var allow, block []*wf.Rule
	for family := range layers {
		for index, layer := range []wf.LayerID{layers[family], packetLayers[family]} {
			makeRule := func(kind string, weight uint64, action wf.Action, checks ...*wf.Match) *wf.Rule {
				id := fmt.Sprintf("%s/%s/%d/%d/%s", globalLabel, plan.Mode, family, index, kind)
				return &wf.Rule{ID: ruleID(id, family), Name: globalLabel, Description: plan.Mode + ":" + id,
					Layer: layer, Sublayer: globalSublayer, Weight: weight, Persistent: true, Conditions: checks,
					Action: action, HardAction: action == wf.ActionBlock}
			}
			for _, cidr := range lanNetworks[family] {
				allow = append(allow, makeRule(cidr, 100, wf.ActionPermit, eq(wf.FieldIPRemoteAddress, netip.MustParsePrefix(cidr))))
			}
			localSeen := map[string]bool{}
			for _, local := range plan.Local {
				if local.Prefix.Addr().Is4() != (family == 0) {
					continue
				}
				name := fmt.Sprintf("on-link/%s/%d", local.Prefix, local.luid)
				if !localSeen[name] {
					allow = append(allow, makeRule(name, 100, wf.ActionPermit,
						eq(wf.FieldIPRemoteAddress, local.Prefix), eq(wf.FieldIPLocalInterface, local.luid)))
					localSeen[name] = true
				}
			}
			if plan.Mode == "tun" {
				tunnel := makeRule("tunnel", 90, wf.ActionPermit, eq(wf.FieldIPLocalInterface, luid))
				if plan.Strict {
					tunnel.ID = ruleID(tunnel.Description+":strict", family)
				}
				if plan.Client != "" {
					allow = append(allow, makeRule("client-exit-block", 2, wf.ActionBlock, eq(wf.FieldIPLocalInterface, luid)))
					tunnel.Name = tunUpstreamLabel
					tunnel.Persistent = false
				}
				allow = append(allow, tunnel)
				seen := map[string]bool{}
				for _, peer := range peers {
					address := peer.Address.Unmap()
					if !address.IsValid() || !address.IsGlobalUnicast() || address.Zone() != "" || peer.Port == 0 ||
						!filepath.IsAbs(peer.Core) || !strings.EqualFold(filepath.Ext(peer.Core), ".exe") {
						return nil, errors.New("invalid upstream endpoint or executable")
					}
					if address.Is4() != (family == 0) {
						continue
					}
					name := "upstream/" + address.String()
					conditions := []*wf.Match{eq(wf.FieldIPRemoteAddress, address)}
					if index == 0 {
						app, err := appID(peer.Core)
						if err != nil {
							return nil, err
						}
						name += fmt.Sprintf("/%d/%s", peer.Port, app)
						conditions = append(conditions, eq(wf.FieldALEAppID, app), eq(wf.FieldIPRemotePort, peer.Port),
							eq(wf.FieldIPProtocol, uint8(6))) // Only the verified TCP transport is enrolled.
					}
					if !seen[name] {
						rule := makeRule(name, 80, wf.ActionPermit, conditions...)
						if plan.Strict {
							rule.Persistent = false
							rule.Name = tunUpstreamLabel
							rule.ID = ruleID(rule.Description+":dynamic", family)
						}
						allow = append(allow, rule)
						seen[name] = true
					}
				}
			}
			deny := makeRule("internet-block", 1, wf.ActionBlock)
			if plan.Strict {
				deny.Description += ":strict"
				deny.ID = ruleID(deny.Description, family)
			}
			block = append(block, deny)
		}
	}
	return append(allow, block...), nil
}

func verifyInstalledPolicy(plan globalPlan, status response, count int, topology func(uint32, uint64) error) error {
	if status.Mode != plan.Mode || status.Count != count || status.Strict != plan.Strict {
		return errors.New("Windows 防护规则读回与安装计划不一致")
	}
	if plan.Mode != "tun" {
		return nil
	}
	if plan.Strict && (!status.Watching || !status.Upstream) {
		return errors.New("Windows 防护规则已写入，但代理上游放行未就绪")
	}
	if err := topology(plan.Interface, status.InterfaceLUID); err != nil {
		return fmt.Errorf("写入防护规则后本机 TUN 路由核验失败。%w", err)
	}
	return nil
}

func trialTUNRules(base []*wf.Rule) []*wf.Rule {
	trial := make([]*wf.Rule, 0, len(base))
	for _, rule := range base {
		copy := *rule
		copy.ID = ruleID(rule.ID.String()+":trial", 0)
		copy.Name = globalTrialLabel
		copy.Persistent = false
		trial = append(trial, &copy)
	}
	return trial
}

func testTUNPolicy(base []*wf.Rule, plan globalPlan, luid uint64) (err error) {
	trial, err := wf.New(&wf.Options{Name: globalTrialLabel, Dynamic: true, TransactionStartTimeout: time.Second})
	if err != nil {
		return err
	}
	var filters []*wf.Rule
	var started time.Time
	defer func() {
		if closeErr := trial.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
		if err != nil && len(filters) > 0 {
			// Read records after withdrawing the trial so diagnosis cannot delay network recovery.
			if reader, readErr := wf.New(&wf.Options{Name: globalTrialLabel, TransactionStartTimeout: time.Second}); readErr == nil {
				defer reader.Close()
				if events, readErr := reader.DropEvents(); readErr == nil {
					if evidence := guardDropEvidence(filters, events, plan.Peers, "", started); evidence != "" {
						err = fmt.Errorf("%w。Windows 记录助手规则拦截了%s", err, evidence)
					}
				}
			}
		}
	}()
	for _, rule := range trialTUNRules(base) {
		if err := trial.AddRule(rule); err != nil {
			return err
		}
	}
	if installed, readErr := trial.Rules(); readErr == nil {
		for _, rule := range installed {
			if rule.Sublayer == globalSublayer && rule.Name == globalTrialLabel {
				filters = append(filters, rule)
			}
		}
	}
	started = time.Now()
	if err := tunnelTopology(plan.Interface, luid); err != nil {
		return fmt.Errorf("临时防护规则下的本机 TUN 路由核验未通过，未写入持久规则。%w", err)
	}
	return nil
}

func guardDropEvidence(rules []*wf.Rule, events []*wf.DropEvent, peers []globalPeer, coreApp string, since time.Time) string {
	blocks := make(map[uint64]bool)
	for _, rule := range rules {
		if rule.Action == wf.ActionBlock && rule.KernelID != 0 {
			blocks[rule.KernelID] = true
		}
	}
	var matched, upstream, probe, dns, core bool
	for _, event := range events {
		if !blocks[event.FilterID] || event.Timestamp.Before(since) {
			continue
		}
		matched = true
		address, port := event.RemoteAddr.Addr().Unmap(), event.RemoteAddr.Port()
		core = core || (coreApp != "" && strings.EqualFold(event.AppID, coreApp) &&
			address.IsGlobalUnicast() && !address.IsPrivate())
		for _, peer := range peers {
			upstream = upstream || (address == peer.Address.Unmap() && (port == 0 || port == peer.Port))
		}
		for _, sample := range tunSamples {
			probe = probe || (address == sample.address && (port == 0 || port == 443))
		}
		dns = dns || port == 53 || port == 853
	}
	var labels []string
	if upstream {
		labels = append(labels, "代理第一跳")
	}
	if probe {
		labels = append(labels, "HTTPS 探测地址")
	}
	if dns {
		labels = append(labels, "DNS 端口")
	}
	if core {
		labels = append(labels, "Xray 公网连接")
	}
	if matched && len(labels) == 0 {
		return "连接（已匹配助手过滤器，目标类别待核对）"
	}
	return strings.Join(labels, "、")
}

func recentGuardDrops(session *wf.Session, rules []*wf.Rule) (response, error) {
	var request struct{ Core string }
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 4096)).Decode(&request); err != nil {
		return response{}, err
	}
	var coreApp string
	if filepath.IsAbs(request.Core) && strings.EqualFold(filepath.Base(request.Core), "xray.exe") {
		coreApp, _ = wf.AppID(request.Core)
	}
	events, err := session.DropEvents()
	if err != nil {
		return response{DropEvidence: "Windows 拦截记录暂时无法读取。"}, nil
	}
	if evidence := guardDropEvidence(rules, events, nil, coreApp, time.Now().Add(-time.Minute)); evidence != "" {
		return response{DropEvidence: "近一分钟内，Windows 记录助手规则拦截了" + evidence + "。"}, nil
	}
	return response{DropEvidence: "近一分钟未读到可归因的 Windows 拦截记录。"}, nil
}

// Read persistent policy and dynamic upstream permits from the same WFP snapshot.
func globalFilters(readRules func() ([]*wf.Rule, error)) ([]*wf.Rule, bool, error) {
	filters, err := readRules()
	if err != nil {
		return nil, false, err
	}
	var ours []*wf.Rule
	for _, filter := range filters {
		if filter.Sublayer == globalSublayer && filter.Name == globalLabel {
			ours = append(ours, filter)
		}
	}
	return ours, activePermits(filters, globalStatus(ours)), nil
}

func globalStatus(rules []*wf.Rule) response {
	result := response{Paths: []string{}, Count: len(rules), Mode: "off"}
	if len(rules) == 0 {
		return result
	}
	mode, _, _ := strings.Cut(rules[0].Description, ":")
	result.Mode = "incomplete"
	if mode != "lock" && mode != "tun" {
		return result
	}
	seen := map[wf.RuleID]*wf.Rule{}
	for _, rule := range rules {
		if !strings.HasPrefix(rule.Description, mode+":") || !rule.Persistent || rule.Disabled {
			return result
		}
		seen[rule.ID] = rule
	}
	var tunLUID uint64
	strictBlocks := 0
	clientBlocks := 0
	for family := range layers {
		for index, layer := range []wf.LayerID{layers[family], packetLayers[family]} {
			prefix := fmt.Sprintf("%s/%s/%d/%d/", globalLabel, mode, family, index)
			for _, cidr := range lanNetworks[family] {
				rule := seen[ruleID(prefix+cidr, family)]
				if rule == nil || rule.Layer != layer || rule.Action != wf.ActionPermit || rule.HardAction ||
					!reflect.DeepEqual(rule.Conditions, []*wf.Match{{Field: wf.FieldIPRemoteAddress,
						Op: wf.MatchTypeEqual, Value: netip.MustParsePrefix(cidr)}}) {
					return result
				}
			}
			block := seen[ruleID(prefix+"internet-block", family)]
			strictBlock := seen[ruleID(mode+":"+prefix+"internet-block:strict", family)]
			if strictBlock != nil {
				if block != nil {
					return result
				}
				block = strictBlock
			}
			if block == nil || block.Layer != layer || block.Action != wf.ActionBlock || !block.HardAction || len(block.Conditions) != 0 {
				return result
			}
			if strings.HasSuffix(block.Description, ":strict") {
				strictBlocks++
			}
			if mode == "tun" {
				tun := seen[ruleID(prefix+"tunnel", family)]
				if strictBlock != nil {
					if tun != nil {
						return result
					}
					tun = seen[ruleID(mode+":"+prefix+"tunnel:strict", family)]
				}
				expectedAction := wf.ActionPermit
				if stopped := seen[ruleID(prefix+"client-exit-block", family)]; stopped != nil {
					if strictBlock == nil || tun != nil || stopped.Weight != 2 {
						return result
					}
					tun, expectedAction = stopped, wf.ActionBlock
					clientBlocks++
				}
				if tun == nil || tun.Layer != layer || tun.Action != expectedAction || tun.HardAction != (expectedAction == wf.ActionBlock) ||
					len(tun.Conditions) != 1 || tun.Conditions[0].Field != wf.FieldIPLocalInterface ||
					tun.Conditions[0].Op != wf.MatchTypeEqual {
					return result
				}
				luid, ok := tun.Conditions[0].Value.(uint64)
				if !ok || luid == 0 || (tunLUID != 0 && tunLUID != luid) {
					return result
				}
				tunLUID = luid
			}
		}
	}
	if strictBlocks != 0 {
		if mode != "tun" || strictBlocks != 4 {
			return result
		}
		for _, rule := range rules {
			if strings.Contains(rule.Description, "/upstream/") {
				return result
			}
		}
		result.Strict = true
	}
	if clientBlocks != 0 && clientBlocks != 4 {
		return result
	}
	result.ProcessBound = clientBlocks == 4
	result.Mode = mode
	result.InterfaceLUID = tunLUID
	return result
}

func tunnelRebindRules(installed []*wf.Rule, luid uint64) ([]*wf.Rule, error) {
	status := globalStatus(installed)
	if status.Mode != "tun" || !status.Strict || !status.ProcessBound || luid == 0 {
		return nil, errors.New("当前没有可重新登记的全机 TUN 防护")
	}
	if status.InterfaceLUID == luid {
		return nil, nil
	}
	var replacements []*wf.Rule
	for _, rule := range installed {
		if !strings.HasSuffix(rule.Description, "/client-exit-block") {
			continue
		}
		newRule := *rule
		newRule.Conditions = []*wf.Match{{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: luid}}
		replacements = append(replacements, &newRule)
	}
	if len(replacements) != 4 {
		return nil, errors.New("登记网卡的 IPv4 和 IPv6 阻断规则不完整")
	}
	return replacements, nil
}

func rebindTUN(s *wf.Session, watcher *tunWatcher, plan globalPlan, luid uint64,
	installed, upstream []*wf.Rule, refresh bool) (response, error) {
	replacements, err := tunnelRebindRules(installed, luid)
	if err != nil {
		return response{}, err
	}
	current, err := s.Rules()
	if err != nil {
		return response{}, err
	}
	if refresh {
		if len(replacements) > 0 || !activePermits(current, globalStatus(installed)) || !tunMonitorRunning() {
			return response{}, errors.New("当前登记或上游状态已变化，未更新守护")
		}
		var preflight processWatch
		defer preflight.close()
		if err := preflight.check(plan); err != nil {
			return response{}, err
		}
		if _, err := adapterGUID(luid); err != nil {
			return response{}, err
		}
	} else if activePermits(current, globalStatus(installed)) {
		return response{}, errors.New("当前隧道已有放行，请重新核验系统状态")
	}
	if err := tunnelTopology(plan.Interface, luid); err != nil {
		return response{}, err
	}
	if err := stopNamedEvent(tunWatchEvent); err != nil {
		return response{}, err
	}
	if err := watcher.start(plan, luid, upstream); err != nil {
		return response{}, fmt.Errorf("保留公网阻断，启动守护失败。请核验系统规则并重新登记 TUN。%w", err)
	}
	if len(replacements) > 0 {
		ids := make([]wf.RuleID, 0, len(replacements))
		for _, rule := range replacements {
			ids = append(ids, rule.ID)
		}
		if err := s.ChangeRules(replacements, ids, watcher.ready); err != nil {
			return response{}, err
		}
	}
	readback, permitted, err := globalFilters(s.Rules)
	if err != nil {
		return response{}, err
	}
	status := globalStatus(readback)
	status.Upstream = permitted
	status.Watching = tunMonitorRunning()
	if !status.ProcessBound || status.InterfaceLUID != luid || status.Count != len(installed) ||
		!status.Watching || !status.Upstream {
		return response{}, errors.New("Windows 防护规则重新登记后读回未通过")
	}
	watcher.note("已重新登记 TUN", fmt.Sprintf("登记网卡 %d，保留全机公网阻断", plan.Interface))
	return status, nil
}

func runGlobal(action string, watcher *tunWatcher) (response, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name, err := windows.UTF16PtrFromString("Global\\CCAssistantInternetGuard")
	if err != nil {
		return response{}, err
	}
	mutex, err := windows.CreateMutex(nil, false, name)
	if mutex == 0 || (err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS)) {
		return response{}, err
	}
	defer windows.CloseHandle(mutex)
	wait, err := windows.WaitForSingleObject(mutex, 5000)
	if err != nil || (wait != windows.WAIT_OBJECT_0 && wait != windows.WAIT_ABANDONED) {
		return response{}, errors.New("the Internet guard is busy or could not be locked")
	}
	defer windows.ReleaseMutex(mutex)
	s, err := wf.New(&wf.Options{Name: globalLabel, TransactionStartTimeout: time.Second})
	if err != nil {
		return response{}, err
	}
	defer s.Close()
	before, permitted, err := globalFilters(s.Rules)
	if err != nil {
		return response{}, err
	}
	if action == "global-status" {
		status := globalStatus(before)
		if status.Strict {
			status.Upstream = permitted
			status.Watching = tunMonitorRunning()
		}
		return status, nil
	}
	if action == "global-evidence" {
		return recentGuardDrops(s, before)
	}
	if action == "global-restore" {
		if err := stopDomestic(); err != nil {
			return response{}, err
		}
		if err := stopNamedEvent(tunWatchEvent); err != nil {
			return response{}, err
		}
		// Remove blocks first to keep the LAN exceptions effective during restoration.
		for _, action := range []wf.Action{wf.ActionBlock, wf.ActionPermit} {
			for _, rule := range before {
				if rule.Action == action {
					if err := s.DeleteRule(rule.ID); err != nil {
						return response{}, err
					}
				}
			}
		}
		left, _, err := globalFilters(s.Rules)
		if err != nil || len(left) != 0 {
			return response{}, errors.Join(err, errors.New("Internet policy removal was not confirmed"))
		}
		return globalStatus(left), nil
	}
	upgrade := action == "global-watch-upgrade"
	refresh := action == "global-watch-refresh"
	rebind := action == "global-watch-rebind" || refresh
	old := globalStatus(before)
	switch {
	case rebind && (old.Mode != "tun" || !old.Strict || !old.ProcessBound):
		return response{}, errors.New("当前没有可重新登记的全机 TUN 防护")
	case upgrade && (old.Mode != "tun" || old.Strict):
		return response{}, errors.New("当前没有可升级的旧版 TUN 规则")
	case !rebind && !upgrade && ((action != "global-install" && action != "global-watch-install") || len(before) != 0):
		return response{}, errors.New("restore the existing Internet policy before applying another")
	}
	var plan globalPlan
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 16384))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&plan); err != nil {
		return response{}, err
	}
	if plan.Strict != (watcher != nil) {
		return response{}, errors.New("strict TUN requires the upstream monitor")
	}
	if rebind && (plan.Mode != "tun" || plan.Client == "") {
		return response{}, errors.New("重新登记需要核验 v2rayN 客户端及 TUN 网卡")
	}
	var luid uint64
	if plan.Mode == "tun" {
		luid, err = interfaceLUID(plan.Interface)
		if err != nil {
			return response{}, err
		}
	}
	localInterfaces := make(map[uint32]uint64)
	for i := range plan.Local {
		route := &plan.Local[i]
		if localInterfaces[route.Interface] == 0 {
			id, err := interfaceLUID(route.Interface)
			if err != nil {
				return response{}, err
			}
			localInterfaces[route.Interface] = id
		}
		route.luid = localInterfaces[route.Interface]
	}
	rules, err := globalRules(plan, luid, wf.AppID)
	if err != nil {
		return response{}, err
	}
	sublayers, err := s.Sublayers()
	if err != nil {
		return response{}, err
	}
	found := false
	for _, layer := range sublayers {
		if layer.ID == globalSublayer {
			if layer.Name != globalLabel || !layer.Persistent {
				return response{}, errors.New("Internet policy sublayer identity mismatch")
			}
			found = true
		}
	}
	if !found {
		if err := s.AddSublayer(&wf.Sublayer{ID: globalSublayer, Name: globalLabel, Weight: 65520, Persistent: true}); err != nil {
			return response{}, err
		}
	}
	var base, upstream []*wf.Rule
	for _, rule := range rules {
		if rule.Persistent {
			base = append(base, rule)
		} else {
			upstream = append(upstream, rule)
		}
	}
	if rebind {
		return rebindTUN(s, watcher, plan, luid, before, upstream, refresh)
	}
	if watcher != nil {
		if err := watcher.start(plan, luid, upstream); err != nil {
			return response{}, err
		}
		if !upgrade {
			// A failed or interrupted test must never leave persistent Internet blocks behind.
			if err := testTUNPolicy(base, plan, luid); err != nil {
				return response{}, err
			}
		}
	}
	var added []wf.RuleID
	var removed []*wf.Rule
	rollback := func(reason error) (response, error) {
		// Put the old rules back before removing their replacements.
		for _, rule := range removed {
			if err := s.AddRule(rule); err != nil {
				return response{}, errors.Join(reason, err, errors.New("旧规则恢复未完成，请核验系统规则"))
			}
		}
		var cleanupErr error
		for i := len(added) - 1; i >= 0; i-- {
			cleanupErr = errors.Join(cleanupErr, s.DeleteRule(added[i]))
		}
		if cleanupErr != nil {
			return response{}, errors.Join(reason, cleanupErr, errors.New("本次新增规则未完全撤回。请核验系统规则"))
		}
		if len(added) != 0 {
			return response{}, fmt.Errorf("%w。本次新增的防护规则已撤回", reason)
		}
		return response{}, reason
	}
	// Install LAN exceptions before any deny rule. A partial failure removes the deny rules first.
	existing := make(map[wf.RuleID]bool, len(before))
	keep := make(map[wf.RuleID]bool, len(base))
	for _, rule := range before {
		existing[rule.ID] = true
	}
	for _, rule := range base {
		keep[rule.ID] = true
		if existing[rule.ID] {
			continue
		}
		if err := s.AddRule(rule); err != nil {
			return rollback(err)
		}
		added = append(added, rule.ID)
	}
	if upgrade {
		// Both sets can coexist, even when v2rayN recreated the TUN with a different LUID.
		if err := tunnelTopology(plan.Interface, luid); err != nil {
			return rollback(err)
		}
		for _, rule := range before {
			if keep[rule.ID] {
				continue
			}
			if err := s.DeleteRule(rule.ID); err != nil {
				return rollback(err)
			}
			removed = append(removed, rule)
		}
	}
	readback, permitted, err := globalFilters(s.Rules)
	if err != nil {
		return rollback(err)
	}
	status := globalStatus(readback)
	status.Upstream = watcher != nil && watcher.session != nil && permitted
	status.Watching = watcher != nil
	started := time.Now()
	if err := verifyInstalledPolicy(plan, status, len(base), tunnelTopology); err != nil {
		result, cause := rollback(err)
		if plan.Mode == "tun" {
			// Read existing events after rollback so diagnostics cannot delay restoring connectivity.
			if events, readErr := s.DropEvents(); readErr == nil {
				if evidence := guardDropEvidence(readback, events, plan.Peers, "", started); evidence != "" {
					return result, fmt.Errorf("%w。Windows 记录助手规则拦截了%s", cause, evidence)
				}
			}
			return result, fmt.Errorf("%w。此次未读到可归因的 Windows 拦截记录", cause)
		}
		return result, cause
	}
	return status, nil
}
