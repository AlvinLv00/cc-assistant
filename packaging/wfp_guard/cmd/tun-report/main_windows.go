// Read-only field recorder for the Windows machine experiencing the outage.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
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
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"cc-assistant/wfp-guard/internal/guardid"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

const worker1536 = "0cd24d3f50732676d233d561ad132f1653307fd7fe8c9f352bd15ef41d4e23fd"

var worker1537 = "F50BA67B02A5E33F0B485E18E079386CC848928D69403B0841A80ABBEF5891EA"
var worker1538 string // Published helper digest supplied by the release build.
var worker1540 string
var worker1541 string
var releaseWorkerDigest, releaseVersion string
var defaultCapture string // "incident" for the single-snapshot field executable.

type aliases map[netip.Addr]string

func (a aliases) endpoint(p netip.AddrPort) string {
	ip := p.Addr().Unmap()
	if !ip.IsValid() {
		return "unknown"
	}
	if a[ip] == "" {
		scope := "public"
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			scope = "local"
		}
		a[ip] = fmt.Sprintf("%s-%d", scope, len(a)+1)
	}
	return fmt.Sprintf("%s:%d", a[ip], p.Port())
}

func kind(path string) string {
	switch name := strings.ToLower(filepath.Base(path)); name {
	case "sing-box-client.exe":
		return "sing-box.exe"
	case "xray.exe", "sing-box.exe", "cc-wfp-guard.exe", "v2rayn.exe":
		return name
	default:
		return "other"
	}
}

func processes() (map[string]string, []string, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseHandle(h)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	ids := map[string]string{}
	var workers []string
	for err = windows.Process32First(h, &p); err == nil; err = windows.Process32Next(h, &p) {
		name := kind(windows.UTF16ToString(p.ExeFile[:]))
		if name == "other" {
			continue
		}
		ids[strconv.FormatUint(uint64(p.ProcessID), 10)] = name
		if name == "cc-wfp-guard.exe" {
			workers = append(workers, workerIdentity(p.ProcessID))
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return ids, workers, err
	}
	return ids, workers, nil
}

func workerIdentity(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "unknown"
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) != nil {
		return "unknown"
	}
	path := windows.UTF16ToString(buf[:size])
	// Only identify persistent helpers in CC Assistant's content-addressed store.
	if !strings.EqualFold(filepath.Base(filepath.Dir(filepath.Dir(path))), "CC Assistant Runtime") {
		return "transient"
	}
	f, err := os.Open(path)
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "unknown"
	}
	digest := fmt.Sprintf("%x", hash.Sum(nil))
	if releaseVersion != "" && strings.EqualFold(digest, releaseWorkerDigest) {
		return releaseVersion
	}
	if digest == worker1536 {
		return "1.5.36"
	}
	if strings.EqualFold(digest, worker1537) {
		return "1.5.37"
	}
	if strings.EqualFold(digest, worker1538) {
		return "1.5.38"
	}
	if strings.EqualFold(digest, worker1540) {
		return "1.5.40"
	}
	if strings.EqualFold(digest, worker1541) {
		return "1.5.42"
	}
	return "other-build-" + digest[:12]
}

func sockets(raw string, ids map[string]string, port uint16, names aliases) (map[string]int, bool) {
	counts := map[string]int{}
	var listener bool
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) != 5 || f[0] != "TCP" {
			continue
		}
		app := ids[f[4]]
		if app != "xray.exe" && app != "sing-box.exe" {
			continue
		}
		local, err1 := netip.ParseAddrPort(f[1])
		remote, err2 := netip.ParseAddrPort(f[2])
		if err1 != nil || err2 != nil {
			continue
		}
		if remote.Port() == 0 && remote.Addr().IsUnspecified() {
			if local.Port() == port && (local.Addr().Unmap() == netip.MustParseAddr("127.0.0.1") || local.Addr().Unmap() == netip.IPv4Unspecified()) {
				listener = true
			}
			continue
		}
		if remote.Addr().IsLoopback() || remote.Addr().IsUnspecified() {
			continue
		}
		counts[app+" "+names.endpoint(remote)+" "+f[3]]++
	}
	return counts, listener
}

func owned(r *wf.Rule) bool {
	return r.Sublayer == guardid.Global
}

func tunnelPermitLUID(r *wf.Rule) uint64 {
	if !owned(r) || r.Disabled || r.Action != wf.ActionPermit || !strings.HasSuffix(r.Description, "/tunnel") ||
		(r.Name != "CC Assistant Internet Guard" && r.Name != "CC Assistant TUN Upstream") || len(r.Conditions) != 1 {
		return 0
	}
	m := r.Conditions[0]
	if m.Field != wf.FieldIPLocalInterface || m.Op != wf.MatchTypeEqual {
		return 0
	}
	luid, _ := m.Value.(uint64)
	return luid
}

type snapshot struct {
	ReportFormat    string
	At              time.Time
	Through         time.Time
	DropsSince      time.Time
	Workers         []string
	GuardBlocks     int
	TunnelIndex     uint32
	IPv4BestRoute   map[string]uint32
	Permitted       []string
	Connections     map[string]int
	RecentDrops     map[string]int
	CoreDropDetails map[string]*dropDetail
	EventCollection string
	HTTPS           string
	Errors          []string
}

type dropDetail struct {
	Count                 int
	Last                  time.Time
	FilterID              uint64
	Owner                 string
	Sublayer              string
	Provider              string
	Layer                 string
	CurrentEndpointPermit bool
}

func coreDropDetail(rule *wf.Rule, id uint64, currentPermit bool) *dropDetail {
	d := &dropDetail{FilterID: id, Owner: "unresolved", CurrentEndpointPermit: currentPermit}
	if rule == nil {
		return d
	}
	d.Owner = "other-sublayer"
	if owned(rule) {
		d.Owner = "assistant-internet-guard"
	}
	d.Layer = rule.Layer.String()
	d.Sublayer = rule.Sublayer.String()
	d.Provider = rule.Provider.String()
	return d
}

func readPolicy(names aliases, s *snapshot, since time.Time) {
	iphelp := windows.NewLazySystemDLL("iphlpapi.dll")
	s.IPv4BestRoute = map[string]uint32{}
	readRoute := func(label string, addr netip.Addr) {
		if !addr.Is4() {
			return
		}
		sock := syscall.RawSockaddrInet4{Family: windows.AF_INET, Addr: addr.As4()}
		var index uint32
		rc, _, _ := iphelp.NewProc("GetBestInterfaceEx").Call(uintptr(unsafe.Pointer(&sock)), uintptr(unsafe.Pointer(&index)))
		if rc == 0 {
			s.IPv4BestRoute[label] = index
		}
	}
	readRoute("Cloudflare", netip.MustParseAddr("1.1.1.1"))
	readRoute("Google", netip.MustParseAddr("8.8.8.8"))
	session, err := wf.New(&wf.Options{Name: "CC Assistant read-only report", TransactionStartTimeout: time.Second})
	if err != nil {
		s.Errors = append(s.Errors, "WFP open: "+err.Error())
		return
	}
	defer session.Close()
	rules, err := session.Rules()
	if err != nil {
		s.Errors = append(s.Errors, "WFP rules: "+err.Error())
		return
	}
	blocks := map[uint64]string{}
	filters := map[uint64]*wf.Rule{}
	permitted := map[string]bool{}
	for _, r := range rules {
		filters[r.KernelID] = r
		if !owned(r) || r.Disabled {
			continue
		}
		if r.Action == wf.ActionBlock {
			s.GuardBlocks++
			blocks[r.KernelID] = r.Layer.String()
		}
		if luid := tunnelPermitLUID(r); luid != 0 {
			var index uint32
			if rc, _, _ := iphelp.NewProc("ConvertInterfaceLuidToIndex").Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&index))); rc == 0 {
				s.TunnelIndex = index
			}
		}
		if r.Name != "CC Assistant TUN Upstream" || r.Action != wf.ActionPermit {
			continue
		}
		var ip netip.Addr
		var port uint16
		var app string
		for _, m := range r.Conditions {
			switch m.Field {
			case wf.FieldIPRemoteAddress:
				ip, _ = m.Value.(netip.Addr)
			case wf.FieldIPRemotePort:
				port, _ = m.Value.(uint16)
			case wf.FieldALEAppID:
				app, _ = m.Value.(string)
			}
		}
		if ip.IsValid() && port != 0 {
			endpoint := names.endpoint(netip.AddrPortFrom(ip, port))
			s.Permitted = append(s.Permitted, kind(app)+" "+endpoint)
			permitted[kind(app)+" "+endpoint] = true
			readRoute(endpoint, ip)
		}
	}
	sort.Strings(s.Permitted)
	events, err := session.DropEvents()
	if err != nil {
		s.Errors = append(s.Errors, "WFP events: "+err.Error())
		return
	}
	s.RecentDrops = map[string]int{}
	s.CoreDropDetails = map[string]*dropDetail{}
	for _, e := range events {
		if e.Timestamp.Before(since) || e.FilterID == 0 {
			continue
		}
		app := kind(e.AppID)
		layer, ours := blocks[e.FilterID]
		if !ours && app != "xray.exe" && app != "sing-box.exe" {
			continue
		}
		owner := "unresolved-filter"
		if filters[e.FilterID] != nil {
			owner = "other-filter"
		}
		if ours {
			owner = "assistant/" + layer
		}
		s.RecentDrops[fmt.Sprintf("%s %s %s proto=%d", owner, app, names.endpoint(e.RemoteAddr), e.IPProtocol)]++
		if app == "xray.exe" || app == "sing-box.exe" {
			endpoint := app + " " + names.endpoint(e.RemoteAddr)
			key := fmt.Sprintf("%s proto=%d filter=%d", endpoint, e.IPProtocol, e.FilterID)
			d := s.CoreDropDetails[key]
			if d == nil {
				d = coreDropDetail(filters[e.FilterID], e.FilterID, e.IPProtocol == 6 && permitted[endpoint])
				s.CoreDropDetails[key] = d
			}
			d.Count++
			if e.Timestamp.After(d.Last) {
				d.Last = e.Timestamp
			}
		}
	}
}

// Query the engine option without changing audit policy or collecting packet payloads.
func eventCollection() string {
	dll := windows.NewLazySystemDLL("fwpuclnt.dll")
	var h windows.Handle
	code, _, _ := dll.NewProc("FwpmEngineOpen0").Call(0, 10, 0, 0, uintptr(unsafe.Pointer(&h)))
	if code != 0 {
		return fmt.Sprintf("unknown (%d)", code)
	}
	defer dll.NewProc("FwpmEngineClose0").Call(uintptr(h))
	var v *struct {
		Type  uint32
		Value uintptr
	}
	code, _, _ = dll.NewProc("FwpmEngineGetOption0").Call(uintptr(h), 0, uintptr(unsafe.Pointer(&v)))
	if code != 0 || v == nil {
		return fmt.Sprintf("unknown (%d)", code)
	}
	defer dll.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&v)))
	if v.Type != 3 {
		return "unknown type"
	} // FWP_UINT32
	if uint32(v.Value) == 0 {
		return "off"
	}
	return "on"
}

func proxyProbe(port uint16) string {
	start := time.Now()
	proxy := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	var phase atomic.Uint32
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { phase.Store(1) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				phase.Store(2)
			}
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", "https://www.gstatic.com/generate_204", nil)
	if err != nil {
		return "request error"
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		stage := [...]string{"CONNECT", "TLS", "HTTP response"}[phase.Load()]
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return fmt.Sprintf("timeout after %s started (%v)", stage, time.Since(start).Round(time.Millisecond))
		}
		return "failed after " + stage + " started"
	}
	defer resp.Body.Close()
	return fmt.Sprintf("HTTP %d in %v", resp.StatusCode, time.Since(start).Round(time.Millisecond))
}

func record(file *os.File, port uint16, once bool) error {
	enc := json.NewEncoder(file)
	names := aliases{}
	start := time.Now()
	since := start.Add(-2 * time.Minute)
	if once {
		since = start.Add(-10 * time.Minute)
	}
	for {
		s := snapshot{ReportFormat: "WFP-incident-2", At: time.Now(), DropsSince: since, EventCollection: eventCollection()}
		ids, workers, err := processes()
		s.Workers = workers
		if err != nil {
			s.Errors = append(s.Errors, "process enumeration: "+err.Error())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		raw, err := exec.CommandContext(ctx, filepath.Join(windowsSystemDir(), "netstat.exe"), "-ano").Output()
		cancel()
		ready := false
		if err != nil {
			s.Errors = append(s.Errors, "TCP enumeration: "+err.Error())
		} else {
			s.Connections, ready = sockets(string(raw), ids, port, names)
		}
		if ready {
			s.HTTPS = proxyProbe(port)
		} else {
			s.HTTPS = fmt.Sprintf("no verified core listener at 127.0.0.1:%d", port)
		}
		readPolicy(names, &s, since)
		s.Through = time.Now()
		since = s.At // adjacent samples overlap during probes so events near a boundary survive.
		if err := enc.Encode(s); err != nil {
			return err
		}
		if err := file.Sync(); err != nil {
			return err
		}
		fmt.Printf("%s  HTTPS %s  WFP blocks %d  upstreams %d  errors %d\n", s.At.Format("15:04:05"), s.HTTPS, s.GuardBlocks, len(s.Permitted), len(s.Errors))
		if once || time.Since(start) >= 10*time.Minute {
			return nil
		}
		time.Sleep(15 * time.Second)
	}
}

func windowsSystemDir() string {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return filepath.Join(os.Getenv("SystemRoot"), "System32")
	}
	return dir
}

func run() error {
	port := uint16(10808)
	once := defaultCapture == "incident"
	for _, arg := range os.Args[1:] {
		if arg == "--once" {
			once = true
			continue
		}
		n, err := strconv.ParseUint(arg, 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("invalid proxy port")
		}
		port = uint16(n)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	pattern := "CC-TUN-report-*.txt"
	if once {
		pattern = "CC-TUN-incident-*.txt"
	}
	f, err := os.CreateTemp(filepath.Dir(exe), pattern)
	if err != nil {
		f, err = os.CreateTemp("", pattern)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if once {
		fmt.Println("TUN 故障现场核验 · 读取当前放行规则和最近十分钟可用的拦截记录，完成一次后停止。")
	} else {
		fmt.Println("测试机 TUN 诊断 · 约十分钟。发生断网后等下一行出现即可关闭。")
	}
	fmt.Println("仅通过本机代理测试 Google 204。报告即时保存至", f.Name())
	if !windows.GetCurrentProcessToken().IsElevated() {
		fmt.Println("当前未提升权限，部分 Windows 拦截证据可能无法读取。")
	}
	return record(f, port, once)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if len(os.Args) == 1 {
		fmt.Println("采集完成。按回车退出。")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
}
