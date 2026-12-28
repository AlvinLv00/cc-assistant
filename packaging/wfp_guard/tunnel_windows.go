package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	tunWatchEvent    = "Global\\CCAssistantTUNGuard.Stop"
	tunUpstreamLabel = "CC Assistant TUN Upstream"
	tunProbeTimeout  = 15 * time.Second
)

var tunSamples = [...]struct {
	address netip.Addr
	url     string
	label   string
	valid   func([]byte) bool
}{
	{netip.MustParseAddr("1.1.1.1"), "https://1.1.1.1/cdn-cgi/trace", "Cloudflare", validTrace},
	{netip.MustParseAddr("8.8.8.8"), "https://dns.google/resolve?name=example.com&type=A", "Google", validDNSAnswer},
}

func validTrace(body []byte) bool {
	for _, field := range bytes.Split(body, []byte("\n")) {
		if raw, ok := bytes.CutPrefix(field, []byte("ip=")); ok {
			ip, err := netip.ParseAddr(string(bytes.TrimSpace(raw)))
			return err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate()
		}
	}
	return false
}

func validDNSAnswer(body []byte) bool {
	var result struct {
		Status *int
		Answer []struct {
			Type int
			Data string
		}
	}
	if json.Unmarshal(body, &result) != nil || result.Status == nil || *result.Status != 0 {
		return false
	}
	for _, answer := range result.Answer {
		if ip, err := netip.ParseAddr(answer.Data); answer.Type == 1 && err == nil && publicIPv4(ip) {
			return true
		}
	}
	return false
}

func validIPInfoAddress(body []byte) bool {
	ip, err := netip.ParseAddr(string(bytes.TrimSpace(body)))
	return err == nil && publicIPv4(ip)
}

func selectTunnelProbeAddress(candidates []netip.Addr, index uint32, route func(netip.Addr) (uint32, error)) (netip.Addr, error) {
	for _, address := range candidates {
		if publicIPv4(address) {
			if routed, err := route(address); err == nil && routed == index {
				return address, nil
			}
		}
	}
	return netip.Addr{}, errors.New("未找到经登记 TUN 网卡的 IPv4 路由")
}

func probeIPInfo(ctx context.Context, index uint32) error {
	const host = "ipinfo.io"
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("DNS 解析超时")
		}
		return errors.New("DNS 解析失败")
	}
	address, err := selectTunnelProbeAddress(addresses, index, bestInterface)
	if err != nil {
		return err
	}
	if err := tunnelRequest(ctx, index, address, "https://"+host+"/ip", validIPInfoAddress); err != nil {
		return err
	}
	_, err = selectTunnelProbeAddress([]netip.Addr{address}, index, bestInterface)
	return err
}

func tunnelTopology(index uint32, luid uint64) error {
	current, err := interfaceLUID(index)
	if err != nil || current != luid {
		return fmt.Errorf("登记的 TUN 网卡已关闭或变化（接口 %d）", index)
	}
	routes, err := effectiveTunnelRoutes(index)
	if err != nil {
		return err
	}
	if routes[0] != index || routes[1] != index {
		return fmt.Errorf("登记的 TUN 接口 %d 未接管 IPv4 公网路由", index)
	}
	return nil
}

type tunnelRouteEvidence struct {
	Indices []uint32 `json:"indices"`
	Routes  []uint32 `json:"routes"`
}

func readTunnelRoutes() (*tunnelRouteEvidence, error) {
	var request struct{ Name string }
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 4096)).Decode(&request); err != nil || request.Name == "" {
		return nil, errors.New("无法读取 TUN 网卡名称")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, errors.New("Windows 无法读取网络接口")
	}
	evidence := &tunnelRouteEvidence{Indices: []uint32{}, Routes: []uint32{}}
	for _, iface := range interfaces {
		if iface.Index > 0 && iface.Flags&net.FlagUp != 0 && strings.EqualFold(iface.Name, request.Name) {
			evidence.Indices = append(evidence.Indices, uint32(iface.Index))
		}
	}
	if len(evidence.Indices) == 1 {
		evidence.Routes, err = effectiveTunnelRoutes(evidence.Indices[0])
		if err != nil {
			return nil, err
		}
	}
	return evidence, nil
}

func probeTunnel(ctx context.Context, index uint32, luid uint64) error {
	if err := tunnelTopology(index, luid); err != nil {
		return err
	}
	// Run the hostname and fixed-address probes within the same deadline.
	type probeResult struct {
		position int
		err      error
	}
	probeCtx, cancel := context.WithTimeout(ctx, tunProbeTimeout)
	defer cancel()
	results := make(chan probeResult, len(tunSamples)+1)
	for position, sample := range tunSamples {
		go func() {
			err := tunnelRequest(probeCtx, index, sample.address, sample.url, sample.valid)
			if err != nil {
				err = fmt.Errorf("%s：%w", sample.label, err)
			}
			results <- probeResult{position, err}
		}()
	}
	go func() {
		err := probeIPInfo(probeCtx, index)
		if err != nil {
			err = fmt.Errorf("IPinfo：%w", err)
		}
		results <- probeResult{len(tunSamples), err}
	}()

	failures := make([]string, cap(results))
	for range failures {
		result := <-results
		if result.err == nil {
			return tunnelTopology(index, luid)
		}
		failures[result.position] = result.err.Error()
	}
	return fmt.Errorf("TUN HTTPS 未通过（%s）", strings.Join(failures, "；"))
}

func tunnelRequest(ctx context.Context, index uint32, address netip.Addr, endpoint string, valid func([]byte) bool) error {
	dialer := net.Dialer{Control: func(_, _ string, conn syscall.RawConn) error {
		return bindInterface(conn, index)
	}}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", netip.AddrPortFrom(address, 443).String())
		},
	}
	client := &http.Client{Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var phase atomic.Uint32
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeStart: func() { phase.Store(1) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				phase.Store(2)
			}
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		var detail *url.Error
		stage := [...]string{"TCP 建连", "TLS 握手", "等待 HTTP 响应"}[phase.Load()]
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("%s超时", stage)
		}
		if errors.As(err, &detail) {
			err = detail.Err
		}
		return fmt.Errorf("%s失败：%w", stage, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("读取 HTTP 响应超时")
		}
		return fmt.Errorf("读取 HTTP 响应失败：%w", err)
	}
	if len(body) > 8192 || !valid(body) {
		return errors.New("响应内容未通过校验")
	}
	return nil
}

func runTunnelProbe() error {
	var request struct{ Interface uint32 }
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 256)).Decode(&request); err != nil {
		return err
	}
	luid, err := interfaceLUID(request.Interface)
	if err != nil {
		return err
	}
	return probeTunnel(context.Background(), request.Interface, luid)
}

type tunWatcher struct {
	id          windows.GUID
	nextAudit   time.Time
	nextRetry   time.Time
	interrupted time.Time
	lastStatus  string
	statusTime  time.Time
	processes   processWatch
	index       uint32
	luid        uint64
	rules       []*wf.Rule
	event       windows.Handle
	session     *wf.Session
	plan        globalPlan
	nextLookup  time.Time
	lookup      chan peerRefresh
	events      []string
	lastNote    string
	lastSeen    map[globalPeer]time.Time
}

func (w *tunWatcher) note(state, reason string) {
	line := state + " · " + reason
	if w.lastNote == line {
		return
	}
	w.lastNote = line
	w.events = append(w.events, time.Now().Format("2006-01-02 15:04:05.000")+"  "+line)
	if len(w.events) > 40 {
		w.events = w.events[1:]
	}
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\CC Assistant\TunMonitor`, registry.SET_VALUE|registry.WOW64_64KEY)
	if err == nil {
		defer key.Close()
		_ = key.SetStringsValue("Transitions", w.events)
	}
}

func tunMonitorRunning() bool {
	name, _ := windows.UTF16PtrFromString(tunWatchEvent)
	event, err := windows.OpenEvent(windows.SYNCHRONIZE, false, name)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(event)
	state, err := windows.WaitForSingleObject(event, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}

func hasUpstreamPath(rules []*wf.Rule) bool {
	// Interface permits carry the same display name as first-hop permits.
	// A TCP dial needs both the executable-specific ALE permit and the
	// outbound packet permit for the same destination address.
	socket := make(map[netip.Addr]bool)
	packet := make(map[netip.Addr]bool)
	for _, rule := range rules {
		if rule.Sublayer != globalSublayer || rule.Name != tunUpstreamLabel || rule.Persistent ||
			rule.Disabled || rule.Action != wf.ActionPermit || !strings.Contains(rule.Description, "/upstream/") {
			continue
		}
		var addr netip.Addr
		var app string
		var port uint16
		var protocol uint8
		for _, match := range rule.Conditions {
			if match.Op != wf.MatchTypeEqual {
				continue
			}
			switch match.Field {
			case wf.FieldIPRemoteAddress:
				addr, _ = match.Value.(netip.Addr)
			case wf.FieldALEAppID:
				app, _ = match.Value.(string)
			case wf.FieldIPRemotePort:
				port, _ = match.Value.(uint16)
			case wf.FieldIPProtocol:
				protocol, _ = match.Value.(uint8)
			}
		}
		if !addr.IsValid() {
			continue
		}
		family := 0
		if addr.Is6() {
			family = 1
		}
		switch rule.Layer {
		case layers[family]:
			if len(rule.Conditions) == 4 && app != "" && port != 0 && protocol == 6 {
				socket[addr] = true
			}
		case packetLayers[family]:
			if len(rule.Conditions) == 1 {
				packet[addr] = true
			}
		}
		if socket[addr] && packet[addr] {
			return true
		}
	}
	return false
}

func (w *tunWatcher) start(plan globalPlan, luid uint64, rules []*wf.Rule) error {
	id, err := adapterGUID(luid)
	if err != nil {
		return err
	}
	w.id = id
	w.index, w.luid, w.rules, w.plan = plan.Interface, luid, rules, plan
	for _, peer := range plan.Peers {
		if peer.Hostname != "" {
			w.lastSeen = make(map[globalPeer]time.Time)
			for _, initial := range plan.Peers {
				w.lastSeen[initial] = time.Now()
			}
			w.nextLookup = time.Now().Add(30 * time.Second)
			break
		}
	}
	name, _ := windows.UTF16PtrFromString(tunWatchEvent)
	event, err := windows.CreateEvent(nil, 1, 0, name)
	if err != nil {
		if event != 0 {
			windows.CloseHandle(event)
		}
		return err
	}
	w.event = event
	return w.refresh()
}

func (w *tunWatcher) closePermits() error {
	if w.session != nil {
		if err := w.session.Close(); err != nil {
			return err
		}
		w.session = nil
	}
	return nil
}

func (w *tunWatcher) close() {
	w.closePermits()
	w.processes.close()
	if w.event != 0 {
		windows.CloseHandle(w.event)
		w.event = 0
	}
}

func (w *tunWatcher) ready() error {
	if err := w.processes.check(w.plan); err != nil {
		return err
	}
	return checkAdapter(w.id, w.index, w.luid)
}

func (w *tunWatcher) refresh() error {
	if err := w.ready(); err != nil {
		wasOpen := w.session != nil
		if closeErr := w.closePermits(); closeErr != nil {
			// Process exit drops the dynamic session even if its RPC could not close it.
			os.Exit(1)
		}
		if wasOpen {
			w.interrupted = time.Now()
			w.lookup = nil
			w.nextLookup = time.Time{}
			w.note("上游放行已收回", err.Error())
		}
		return err
	}
	if w.session != nil {
		return nil
	}
	s, err := wf.New(&wf.Options{Name: tunUpstreamLabel, Dynamic: true, TransactionStartTimeout: time.Second})
	if err != nil {
		return err
	}
	if !w.interrupted.IsZero() && w.plan.Client != "" {
		if err := verifyGuardBase(s, w.luid); err != nil {
			s.Close()
			return err
		}
	}
	if err := s.ChangeRules(w.rules, nil, w.ready); err != nil {
		s.Close()
		return err
	}
	w.session = s
	if w.interrupted.IsZero() {
		w.note("上游放行已建立", fmt.Sprintf("登记网卡 %d 与两条公网路由均通过核验", w.index))
	} else {
		w.note("上游放行已恢复", fmt.Sprintf("中断 %.1f 秒，进程与网卡 %d 已恢复，未探测网站", time.Since(w.interrupted).Seconds(), w.index))
		w.interrupted = time.Time{}
	}
	w.nextAudit = time.Time{}
	return nil
}

func (w *tunWatcher) run() {
	for {
		state, err := windows.WaitForSingleObject(w.event, 250)
		if err != nil || state != uint32(windows.WAIT_TIMEOUT) {
			return
		}
		// Closing the session removes both connection and packet layer permits.
		w.tick(time.Now())
	}
}

// Poll the operating system only. An HTTP or DNS timeout is never a cutoff signal.
func (w *tunWatcher) tick(now time.Time) {
	if w.session == nil {
		if now.Before(w.nextRetry) {
			return
		}
		w.nextRetry = now.Add(time.Second)
		if w.plan.Client != "" {
			oldIndex, oldLUID := w.index, w.luid
			if err := w.recoverAdapter(); err != nil {
				w.publish("waiting", err.Error(), now)
				return
			}
			if oldIndex != w.index || oldLUID != w.luid {
				w.note("原 TUN 网卡已找回", fmt.Sprintf("身份核对通过，当前接口 %d，正在复查放行", w.index))
			}
		}
	}
	if err := w.refresh(); err != nil {
		w.publish("waiting", err.Error(), now)
		return
	}
	if w.plan.Client != "" && !now.Before(w.nextAudit) {
		w.nextAudit = now.Add(5 * time.Second)
		if err := w.auditPermits(); err != nil {
			w.note("放行核验未完成", err.Error())
			w.publish("retry", err.Error(), now)
			return
		}
		w.publish("ready", "动态放行已核对", now)
	}
	if w.lastSeen != nil {
		w.refreshPeers()
	}
}

// Advisory only. A non-elevated UI must never treat a heartbeat as a fresh
// system policy readback or use it to authorize a change.
func (w *tunWatcher) publish(state, detail string, now time.Time) {
	if w.lastStatus == state+detail && now.Sub(w.statusTime) < 5*time.Second {
		return
	}
	w.lastStatus, w.statusTime = state+detail, now
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\CC Assistant\TunMonitor`, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	defer key.Close()
	data, err := json.Marshal(map[string]any{"state": state, "detail": detail, "time": now.Unix(), "luid": w.luid, "pid": os.Getpid()})
	if err == nil {
		_ = key.SetStringValue("Recovery", string(data))
	}
}
