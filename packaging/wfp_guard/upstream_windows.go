package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/tailscale/wf"
)

var reservedPeerRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

// Resolve only the registered first hops. A failed or incomplete answer leaves
// the last working set in place. Never derive a permit from a browser request.
func resolveUpstreams(peers []globalPeer, lookup func(context.Context, string, string) ([]netip.Addr, error)) []globalPeer {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	answers := map[string][]netip.Addr{}
	unique := map[globalPeer]bool{}
	var result []globalPeer
	for _, peer := range peers {
		addresses := []netip.Addr{peer.Address}
		if peer.Hostname != "" {
			addresses = answers[peer.Hostname]
			if addresses == nil {
				var err error
				addresses, err = lookup(ctx, "ip", peer.Hostname)
				if err != nil || len(addresses) == 0 || len(addresses) > 24 {
					return nil
				}
				answers[peer.Hostname] = addresses
			}
		}
		for _, addr := range addresses {
			addr = addr.Unmap()
			if addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsPrivate() ||
				(addr.Is4() && !publicIPv4(addr)) ||
				(addr.Is6() && !netip.MustParsePrefix("2000::/3").Contains(addr)) {
				return nil
			}
			for _, prefix := range reservedPeerRanges {
				if prefix.Contains(addr) {
					return nil
				}
			}
			peer.Address = addr
			if !unique[peer] {
				unique[peer] = true
				result = append(result, peer)
			}
		}
	}
	if len(result) > 24 {
		return nil
	}
	return result
}

type peerRefresh struct {
	peers []globalPeer
	lan   bool
}

func (w *tunWatcher) refreshPeers() {
	now := time.Now()
	if w.lookup == nil {
		if now.Before(w.nextLookup) {
			return
		}
		w.lookup = make(chan peerRefresh, 1)
		snapshot := &tunWatcher{plan: w.plan}
		go func(result chan<- peerRefresh) {
			peers, lan := refreshedUpstreams(snapshot.plan.Peers, net.DefaultResolver.LookupNetIP, snapshot.lookupFirstHopLAN)
			result <- peerRefresh{peers, lan}
		}(w.lookup)
		return
	}
	select {
	case update := <-w.lookup:
		w.lookup = nil
		w.nextLookup = now.Add(30 * time.Second)
		if len(update.peers) > 0 {
			if update.lan {
				w.note("前置域名已通过局域网 DNS 解析", "仅核对登记的代理服务器，继续执行全机防护")
			}
			w.replacePeers(update.peers, now)
		} else {
			w.note("前置域名暂时无法解析", "保留上次放行范围，稍后自动重试")
		}
	default:
	}
}

func peerWindow(previous map[globalPeer]time.Time, peers []globalPeer, now time.Time) ([]globalPeer, map[globalPeer]time.Time) {
	active := make(map[globalPeer]time.Time, len(peers))
	for _, p := range peers {
		active[p] = now
	}
	// Allow existing transports a bounded overlap during a DNS rotation.
	for p, seen := range previous {
		if _, exists := active[p]; !exists && now.Sub(seen) < 2*time.Minute && len(peers) < 24 {
			active[p] = seen
			peers = append(peers, p)
		}
	}
	return peers, active
}

func connectedPeerWindow(previous map[globalPeer]time.Time, peers []globalPeer, now time.Time, sidecar string) (map[globalPeer]time.Time, error) {
	_, active := peerWindow(previous, peers, now)
	byFamily := map[bool]map[netip.AddrPort][]globalPeer{}
	for peer := range previous {
		if _, retained := active[peer]; retained {
			continue
		}
		v6 := peer.Address.Is6()
		if byFamily[v6] == nil {
			byFamily[v6] = map[netip.AddrPort][]globalPeer{}
		}
		key := netip.AddrPortFrom(peer.Address, peer.Port)
		byFamily[v6][key] = append(byFamily[v6][key], peer)
	}
	for v6, candidates := range byFamily {
		connected, err := connectedPeerOwners(v6, candidates, sidecar)
		if err != nil {
			return nil, err
		}
		for peer := range connected {
			active[peer] = now
		}
	}
	if len(active) > 24 {
		return nil, fmt.Errorf("现有连接仍在使用登记的前置，等待连接释放后再更新 %d 个地址", len(active))
	}
	return active, nil
}

func (w *tunWatcher) replacePeers(peers []globalPeer, now time.Time) {
	active, err := connectedPeerWindow(w.lastSeen, peers, now, w.plan.Sidecar)
	if err != nil {
		w.note("暂缓更新第一跳放行", err.Error())
		return
	}
	if len(active) == len(w.lastSeen) {
		same := true
		for p := range active {
			if _, ok := w.lastSeen[p]; !ok {
				same = false
				break
			}
		}
		if same {
			w.lastSeen = active
			return
		}
	}
	plan := w.plan
	plan.Peers = make([]globalPeer, 0, len(active))
	for peer := range active {
		plan.Peers = append(plan.Peers, peer)
	}
	all, err := globalRules(plan, w.luid, wf.AppID)
	if err != nil {
		return
	}
	var next []*wf.Rule
	for _, r := range all {
		if !r.Persistent {
			next = append(next, r)
		}
	}
	add, remove := upstreamDelta(w.rules, next)
	if err := w.session.ChangeRules(add, remove, w.ready); err != nil {
		w.note("更新第一跳放行失败", err.Error())
		w.refresh()
		return
	}
	w.rules, w.lastSeen = next, active
	w.note("已更新第一跳", fmt.Sprintf("新增 %d 条、撤销 %d 条放行规则", len(add), len(remove)))
}

func upstreamDelta(current, next []*wf.Rule) (add []*wf.Rule, remove []wf.RuleID) {
	remaining := make(map[wf.RuleID]bool, len(current))
	for _, r := range current {
		remaining[r.ID] = true
	}
	for _, r := range next {
		if !remaining[r.ID] {
			add = append(add, r)
		}
		delete(remaining, r.ID)
	}
	for id := range remaining {
		remove = append(remove, id)
	}
	return add, remove
}
