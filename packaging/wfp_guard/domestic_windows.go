package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/tailscale/wf"
	"go4.org/netipx"
	"golang.org/x/sys/windows"
)

const (
	domesticLabel = "CC Assistant Domestic Direct"
	domesticEvent = "Global\\CCAssistantDomesticDirect.Stop"
	healthLease   = 9 * time.Second
)

var getBestInterface = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestInterfaceEx")

type domesticPlan struct {
	Client      string           `json:"client,omitempty"`
	Core        string           `json:"core,omitempty"`
	Sidecar     string           `json:"sidecar,omitempty"`
	Port        uint16           `json:"port"`
	Token       string           `json:"token"`
	Tunnel      uint32           `json:"tunnel"`
	Physical    uint32           `json:"physical"`
	Source      netip.Addr       `json:"source"`
	Runtime     string           `json:"runtime"`
	Asset       string           `json:"asset"`
	AssetSize   int64            `json:"assetSize"`
	AssetTime   int64            `json:"assetTime"`
	Networks    []netip.Prefix   `json:"networks"`
	DeniedNames []string         `json:"deniedNames"`
	Fallback    domesticFallback `json:"fallback"`
}

type domesticSample struct {
	Direct uint64 `json:"direct"`
	Proxy  uint64 `json:"proxy"`
}

type domesticRelay struct {
	processMu sync.Mutex
	processes processWatch
	plan      domesticPlan
	networks  *netipx.IPSet
	tunLUID   uint64
	physLUID  uint64
	app       string
	mu        sync.Mutex
	last      time.Time
	digest    [32]byte
	armed     bool
	reason    string
	connected uint64
	attempted uint64
	proxied   uint64
	lastIssue string
	samples   map[string]domesticSample
	epoch     uint64
	flows     map[*leasedFlow]struct{}
}

type leasedFlow struct {
	client  net.Conn
	cancel  context.CancelFunc
	session *wf.Session
}

func bindInterface(conn syscall.RawConn, index uint32) error {
	var callErr error
	err := conn.Control(func(fd uintptr) {
		// Windows expects IP_UNICAST_IF in network byte order.
		var packed [4]byte
		binary.BigEndian.PutUint32(packed[:], index)
		callErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31,
			int(binary.LittleEndian.Uint32(packed[:])))
	})
	return errors.Join(err, callErr)
}

func bestInterface(destination netip.Addr) (uint32, error) {
	var index uint32
	address := syscall.RawSockaddrInet4{Family: windows.AF_INET, Addr: destination.As4()}
	code, _, _ := getBestInterface.Call(uintptr(unsafe.Pointer(&address)), uintptr(unsafe.Pointer(&index)))
	if code != 0 || index == 0 {
		return 0, errors.New("公网路由不可用")
	}
	return index, nil
}

func publicIPv4(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) &&
		!netip.MustParsePrefix("0.0.0.0/8").Contains(ip) &&
		!netip.MustParsePrefix("240.0.0.0/4").Contains(ip)
}

func (r *domesticRelay) topology() error {
	if err := tunnelTopology(r.plan.Tunnel, r.tunLUID); err != nil {
		return err
	}
	luid, err := interfaceLUID(r.plan.Physical)
	if err != nil || luid != r.physLUID {
		return errors.New("本地宽带网卡已变化")
	}
	adapter, err := net.InterfaceByIndex(int(r.plan.Physical))
	if err != nil {
		return errors.New("本地宽带网卡不可用")
	}
	addresses, err := adapter.Addrs()
	if err != nil || !slices.ContainsFunc(addresses, func(address net.Addr) bool {
		cidr, err := netip.ParsePrefix(address.String())
		return err == nil && cidr.Addr().Unmap() == r.plan.Source
	}) {
		return errors.New("本地宽带 IPv4 地址已变化")
	}
	return nil
}

func (r *domesticRelay) qualifyingRuntime() error {
	if r.plan.Client != "" {
		r.processMu.Lock()
		err := r.processes.check(globalPlan{Client: r.plan.Client, Sidecar: r.plan.Sidecar, Peers: []globalPeer{{Core: r.plan.Core}}})
		r.processMu.Unlock()
		if err != nil {
			return err
		}
	}
	r.mu.Lock()
	armed, digest := r.armed, r.digest
	r.mu.Unlock()
	if !armed {
		return errors.New("等待 v2rayN 重载国内直连规则")
	}
	data, err := os.ReadFile(r.plan.Runtime)
	if err != nil || sha256.Sum256(data) != digest {
		return errors.New("v2rayN 运行配置已变化，需重新应用国内直连")
	}
	meta, err := os.Stat(r.plan.Asset)
	if err != nil || meta.Size() != r.plan.AssetSize || meta.ModTime().UnixNano() != r.plan.AssetTime {
		return errors.New("AgentRoute IP 数据已更新，需重新应用国内直连")
	}
	return r.topology()
}

func (r *domesticRelay) health() error {
	if err := r.qualifyingRuntime(); err != nil {
		return err
	}
	s, err := wf.New(&wf.Options{Name: domesticLabel})
	if err != nil {
		return errors.New("无法读取全机防护规则")
	}
	rules, permitted, err := globalFilters(s.Rules)
	defer s.Close()
	if err != nil {
		return errors.New("无法读取全机防护规则")
	}
	policy := globalStatus(rules)
	if policy.Mode != "tun" || policy.InterfaceLUID != r.tunLUID {
		return errors.New("全机 TUN 防护未就绪")
	}
	if policy.Strict && !permitted {
		return errors.New("TUN 上游已熔断")
	}
	return r.qualifyingRuntime()
}

func (r *domesticRelay) pause(reason string) {
	r.mu.Lock()
	r.last = time.Time{}
	r.reason = reason
	r.epoch++
	var sessions []*wf.Session
	for flow := range r.flows {
		flow.cancel()
		flow.client.Close()
		if flow.session != nil {
			sessions = append(sessions, flow.session)
			flow.session = nil
		}
	}
	r.mu.Unlock()
	for _, session := range sessions {
		session.Close()
	}
}

func (r *domesticRelay) monitor(ctx context.Context) {
	fast := time.NewTicker(400 * time.Millisecond)
	slow := time.NewTicker(3 * time.Second)
	defer fast.Stop()
	defer slow.Stop()
	results := make(chan error, 1)
	running := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-fast.C:
			if err := r.qualifyingRuntime(); err != nil {
				r.pause(err.Error())
				continue
			}
			r.mu.Lock()
			expired := !r.last.IsZero() && time.Since(r.last) >= healthLease
			r.mu.Unlock()
			if expired {
				r.pause("本机防护核验已过期")
			}
		case <-slow.C:
			if !running {
				running = true
				go func() { results <- r.health() }()
			}
		case err := <-results:
			running = false
			if err != nil {
				r.pause(err.Error())
			} else {
				r.mu.Lock()
				r.last = time.Now()
				r.reason = "本机 TUN、AgentRoute 配置与防护规则已核验，国内 IPv4 TCP 可按规则直连"
				r.mu.Unlock()
			}
		}
	}
}

func (r *domesticRelay) qualify(name string, ip netip.Addr) bool {
	return r.allowedHost(name) && publicIPv4(ip) && r.networks.Contains(ip)
}

func (r *domesticRelay) allowedHost(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, rule := range r.plan.DeniedNames {
		kind, host, _ := strings.Cut(rule, ":")
		if name == host || (kind == "domain" && strings.HasSuffix(name, "."+host)) {
			return false
		}
	}
	return true
}

type previewConn struct {
	net.Conn
	reader io.Reader
}

func (c previewConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c previewConn) Write(p []byte) (int, error) { return len(p), nil }

func previewDestination(client net.Conn) (string, []byte, bool) {
	var wire bytes.Buffer
	reader := io.TeeReader(io.LimitReader(client, 64<<10), &wire)
	var host string
	var ech bool
	tlsConfig := &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		ech = slices.Contains(info.Extensions, uint16(0xfe0d))
		if !ech {
			host = info.ServerName
		}
		return nil, errors.New("client hello inspection ended")
	}}
	_ = tls.Server(previewConn{Conn: client, reader: reader}, tlsConfig).Handshake()
	return strings.TrimSuffix(strings.ToLower(host), "."), wire.Bytes(), ech
}

func (r *domesticRelay) openLease(ctx context.Context, flow *leasedFlow, remote netip.Addr, port uint16) error {
	r.mu.Lock()
	epoch := r.epoch
	healthy := !r.last.IsZero() && time.Since(r.last) < healthLease
	r.mu.Unlock()
	if !healthy || ctx.Err() != nil {
		return errors.New("TUN health is not current")
	}
	session, err := wf.New(&wf.Options{Name: domesticLabel, Dynamic: true, TransactionStartTimeout: 400 * time.Millisecond})
	if err != nil {
		return err
	}
	matches := []*wf.Match{
		{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: remote},
		{Field: wf.FieldIPLocalAddress, Op: wf.MatchTypeEqual, Value: r.plan.Source},
		{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: r.physLUID},
	}
	// Each connection owns a dynamic session. Bound a TCP connect by executable, interface, source, destination and port.
	for index, layer := range []wf.LayerID{layers[0], packetLayers[0]} {
		conditions := slices.Clone(matches)
		if index == 0 {
			conditions = append(conditions, &wf.Match{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: r.app},
				&wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: port},
				&wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: uint8(6)})
		}
		id, err := windows.GenerateGUID()
		if err == nil {
			err = session.AddRule(&wf.Rule{ID: wf.RuleID(id), Layer: layer, Sublayer: globalSublayer,
				Name: domesticLabel, Weight: 88, Action: wf.ActionPermit, Conditions: conditions})
		}
		if err != nil {
			session.Close()
			return err
		}
	}
	r.mu.Lock()
	if r.epoch != epoch || time.Since(r.last) >= healthLease || ctx.Err() != nil {
		r.mu.Unlock()
		session.Close()
		return errors.New("TUN health changed during filter installation")
	}
	flow.session = session
	r.mu.Unlock()
	return nil
}

func (r *domesticRelay) connect(ctx context.Context, client net.Conn, name string, port uint16) {
	fail := func() { client.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if port != 443 {
		fail()
		return
	}
	r.mu.Lock()
	r.attempted++
	healthy := !r.last.IsZero() && time.Since(r.last) < healthLease
	r.mu.Unlock()
	if !healthy {
		fail()
		return
	}
	// Xray TUN can pass the original IP. Inspect the client bytes before opening any physical connection.
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	host, initial, ech := previewDestination(client)
	if len(initial) == 0 || ctx.Err() != nil {
		r.noteIssue("客户端未发送 TLS 握手")
		return
	}
	if r.qualifyingRuntime() != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	flow := &leasedFlow{client: client, cancel: cancel}
	r.mu.Lock()
	if len(r.flows) >= 96 {
		r.mu.Unlock()
		cancel()
		return
	}
	r.flows[flow] = struct{}{}
	r.mu.Unlock()
	defer func() {
		cancel()
		r.mu.Lock()
		if flow.session != nil {
			flow.session.Close()
			flow.session = nil
		}
		delete(r.flows, flow)
		r.mu.Unlock()
	}()
	server, err := r.directConnect(ctx, flow, name, host, port, ech)
	proxied := err != nil
	if err != nil {
		r.noteIssue(err.Error())
		r.mu.Lock()
		if flow.session != nil {
			flow.session.Close()
			flow.session = nil
		}
		r.mu.Unlock()
		if r.qualifyingRuntime() != nil || ctx.Err() != nil || r.plan.Fallback.Port == 0 {
			return
		}
		server, err = r.fixedConnect(ctx, name, port)
		if err != nil {
			r.noteIssue("直连未通过，固定代理连接也失败")
			return
		}
	}
	defer server.Close()
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	server.SetWriteDeadline(time.Now().Add(6 * time.Second))
	if _, err := server.Write(initial); err != nil {
		return
	}
	server.SetWriteDeadline(time.Time{})
	r.mu.Lock()
	if host == "" {
		host = strings.TrimSuffix(strings.ToLower(name), ".")
	}
	sample := r.samples[host]
	if proxied {
		r.proxied++
		sample.Proxy++
	} else {
		r.connected++
		sample.Direct++
	}
	if host == "www.baidu.com" || host == "www.qq.com" {
		r.samples[host] = sample
	}
	r.mu.Unlock()
	client.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		io.Copy(server, client)
		server.(*net.TCPConn).CloseWrite()
		close(done)
	}()
	io.Copy(client, server)
	client.Close()
	<-done
}

func (r *domesticRelay) noteIssue(issue string) {
	r.mu.Lock()
	r.lastIssue = issue
	r.mu.Unlock()
}

func (r *domesticRelay) directConnect(ctx context.Context, flow *leasedFlow, name, host string, port uint16, ech bool) (net.Conn, error) {
	if ech {
		return nil, errors.New("TLS 握手含 ECH 扩展")
	}
	if !r.allowedHost(host) {
		return nil, errors.New("无法核对 TLS 目的域名")
	}
	var destinations []netip.Addr
	if ip, err := netip.ParseAddr(name); err == nil {
		destinations = []netip.Addr{ip.Unmap()}
	} else if strings.EqualFold(strings.TrimSuffix(name, "."), host) {
		lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
		var err error
		destinations, err = net.DefaultResolver.LookupNetIP(lookup, "ip4", host)
		cancel()
		if err != nil {
			return nil, errors.New("目的域名的 IPv4 解析失败")
		}
	} else {
		return nil, errors.New("代理目的域名与 TLS 域名不一致")
	}
	var remote netip.Addr
	for _, ip := range destinations {
		if r.qualify(host, ip.Unmap()) {
			remote = ip.Unmap()
			break
		}
	}
	if !remote.IsValid() {
		return nil, errors.New("没有匹配国内 IP 规则的 IPv4 地址")
	}
	if err := r.openLease(ctx, flow, remote, port); err != nil {
		return nil, fmt.Errorf("Windows 临时直连规则未生效：%w", err)
	}
	if err := r.qualifyingRuntime(); err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: 4 * time.Second,
		LocalAddr: &net.TCPAddr{IP: r.plan.Source.AsSlice()}, Control: func(_, _ string, conn syscall.RawConn) error {
			return bindInterface(conn, r.plan.Physical)
		}}
	server, err := dialer.DialContext(ctx, "tcp4", netip.AddrPortFrom(remote, port).String())
	if err != nil {
		return nil, errors.New("本地宽带连接国内地址失败")
	}
	return server, nil
}

func readBytes(reader io.Reader, n int) ([]byte, error) {
	p := make([]byte, n)
	_, err := io.ReadFull(reader, p)
	return p, err
}

func socksDestination(reader io.Reader, client io.Writer, token string) (string, uint16, error) {
	invalid := errors.New("invalid or unauthorized SOCKS5 request")
	count, err := readBytes(reader, 1)
	if err != nil {
		return "", 0, invalid
	}
	methods, err := readBytes(reader, int(count[0]))
	if err != nil || !bytes.Contains(methods, []byte{2}) {
		client.Write([]byte{5, 255})
		return "", 0, invalid
	}
	if _, err := client.Write([]byte{5, 2}); err != nil {
		return "", 0, err
	}
	header, err := readBytes(reader, 2)
	if err != nil || header[0] != 1 {
		return "", 0, invalid
	}
	user, err := readBytes(reader, int(header[1]))
	if err != nil {
		return "", 0, invalid
	}
	length, err := readBytes(reader, 1)
	if err != nil {
		return "", 0, invalid
	}
	password, err := readBytes(reader, int(length[0]))
	if err != nil || string(user) != "cc-domestic" || subtle.ConstantTimeCompare(password, []byte(token)) != 1 {
		client.Write([]byte{1, 1})
		return "", 0, invalid
	}
	if _, err := client.Write([]byte{1, 0}); err != nil {
		return "", 0, err
	}
	request, err := readBytes(reader, 4)
	if err != nil || request[0] != 5 || request[1] != 1 || request[2] != 0 {
		client.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", 0, invalid
	}
	var host string
	switch request[3] {
	case 1:
		p, err := readBytes(reader, 4)
		if err != nil {
			return "", 0, err
		}
		host = net.IP(p).String()
	case 4:
		p, err := readBytes(reader, 16)
		if err != nil {
			return "", 0, err
		}
		host = net.IP(p).String()
	case 3:
		n, err := readBytes(reader, 1)
		if err != nil {
			return "", 0, err
		}
		p, err := readBytes(reader, int(n[0]))
		if err != nil {
			return "", 0, err
		}
		host = string(p)
		if host == "" || strings.IndexFunc(host, func(c rune) bool {
			return !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-')
		}) >= 0 {
			return "", 0, invalid
		}
	default:
		client.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", 0, invalid
	}
	p, err := readBytes(reader, 2)
	if err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(p), nil
}

func (r *domesticRelay) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	// SOCKS protocol parsing uses unbuffered reads so early application bytes survive the handshake.
	first, err := readBytes(conn, 1)
	if err != nil {
		return
	}
	if first[0] == 5 {
		name, port, err := socksDestination(conn, conn, r.plan.Token)
		if err == nil {
			r.connect(ctx, conn, name, port)
		} else {
			r.noteIssue("本机代理的 SOCKS 握手未完成")
		}
		return
	}
	if first[0] != 'C' {
		return
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || subtle.ConstantTimeCompare([]byte(fields[0]), []byte(r.plan.Token)) != 1 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch fields[1] {
	case "arm":
		if len(fields) != 3 || r.armed {
			return
		}
		digest, err := hex.DecodeString(fields[2])
		if err != nil || len(digest) != len(r.digest) {
			return
		}
		copy(r.digest[:], digest)
		r.armed = true
		r.reason = "等待 TUN 出口核验"
	case "status":
	default:
		return
	}
	json.NewEncoder(conn).Encode(map[string]any{"ok": true, "healthy": !r.last.IsZero() && time.Since(r.last) < healthLease,
		"reason": r.reason, "connected": r.connected, "attempted": r.attempted, "proxied": r.proxied,
		"lastIssue": r.lastIssue, "samples": r.samples})
}

func serveDomestic() error {
	var plan domesticPlan
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 2<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&plan); err != nil {
		return err
	}
	if len(plan.Token) != 64 || plan.Port < 1024 || plan.Tunnel == plan.Physical || !plan.Source.Is4() ||
		!filepath.IsAbs(plan.Runtime) || !filepath.IsAbs(plan.Asset) || plan.AssetSize < 1 ||
		len(plan.Networks) < 1 || len(plan.Networks) > 50000 {
		return errors.New("invalid domestic direct plan")
	}
	var ranges netipx.IPSetBuilder
	for _, prefix := range plan.Networks {
		if !prefix.IsValid() || prefix.Bits() < 8 || !publicIPv4(prefix.Addr()) || prefix.Masked() != prefix {
			return errors.New("invalid domestic IPv4 range")
		}
		ranges.AddPrefix(prefix)
	}
	set, err := ranges.IPSet()
	if err != nil {
		return err
	}
	tun, err := interfaceLUID(plan.Tunnel)
	if err != nil {
		return err
	}
	physical, err := interfaceLUID(plan.Physical)
	if err != nil {
		return err
	}
	binaryPath, err := os.Executable()
	if err != nil {
		return err
	}
	app, err := wf.AppID(binaryPath)
	if err != nil {
		return err
	}
	name, _ := windows.UTF16PtrFromString(domesticEvent)
	event, err := windows.CreateEvent(nil, 1, 0, name)
	if event == 0 || err != nil {
		if event != 0 {
			windows.CloseHandle(event)
		}
		return fmt.Errorf("cannot claim domestic direct session: %w", err)
	}
	defer windows.CloseHandle(event)
	listener, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(int(plan.Port)))
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop, err := plan.Fallback.start(ctx, plan.Token)
	if err != nil {
		return fmt.Errorf("固定代理备用通道未启动：%w", err)
	}
	defer stop()
	r := &domesticRelay{plan: plan, networks: set, tunLUID: tun, physLUID: physical, app: app,
		reason: "等待 v2rayN 重载规则", flows: make(map[*leasedFlow]struct{}), samples: make(map[string]domesticSample)}
	go r.monitor(ctx)
	go func() {
		windows.WaitForSingleObject(event, windows.INFINITE)
		cancel()
		r.pause("国内直连已停止")
		listener.Close()
	}()
	var workers sync.WaitGroup
	slots := make(chan struct{}, 112)
	for {
		conn, err := listener.Accept()
		if err != nil {
			cancel()
			r.pause("国内直连已停止")
			workers.Wait()
			return nil
		}
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				r.handle(ctx, conn)
			}()
		default:
			conn.Close()
		}
	}
}

func stopDomestic() error {
	return stopNamedEvent(domesticEvent)
}

func stopNamedEvent(event string) error {
	name, _ := windows.UTF16PtrFromString(event)
	handle, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	err = windows.SetEvent(handle)
	windows.CloseHandle(handle)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 120; attempt++ {
		handle, err := windows.OpenEvent(windows.SYNCHRONIZE, false, name)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		if err != nil {
			return err
		}
		windows.CloseHandle(handle)
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%s did not stop", event)
}
