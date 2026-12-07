// Probe the running local proxy, then start a disposable Xray with the same DNS
// and proxy chain and collect only known diagnostic markers from its output.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const endpoint = "https://www.gstatic.com/generate_204"

type obj = map[string]any

func object(v any) obj { x, _ := v.(map[string]any); return x }

type sample struct {
	Status  int
	Stage   string
	Seconds float64
}
type report struct {
	Live, Isolated *sample
	Markers        []string
	Issue          string `json:",omitempty"`
}

func probe(proxy *url.URL, target string, budget time.Duration) *sample {
	start := time.Now()
	stage := "connecting-proxy-or-negotiating-SOCKS"
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	// Hooks may run on transport goroutines even after a deadline fires.
	events := make(chan string, 3)
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { events <- "target-TLS-started" },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				events <- "target-TLS-complete"
			}
		},
		GotFirstResponseByte: func() { events <- "response-started" },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, target, nil)
	if err != nil {
		return &sample{Stage: "invalid-request"}
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	count := len(events)
	for i := 0; i < count; i++ {
		stage = <-events
	}
	s := &sample{Stage: stage, Seconds: time.Since(start).Round(time.Millisecond).Seconds()}
	if err == nil {
		resp.Body.Close()
		s.Status = resp.StatusCode
		s.Stage = "http-response"
	}
	return s
}

var signatures = []struct{ fragment, label string }{
	{"failed to retrieve response", "dns-response-failure"}, {"failed to lookup", "dns-lookup-failure"},
	{"no such host", "hostname-not-found"}, {"got answer:", "dns-answer-seen"},
	{"dialing websocket", "websocket-dial-attempt"}, {"failed to dial websocket", "websocket-dial-failure"},
	{"bad handshake", "websocket-handshake-rejected"}, {"x509:", "certificate-error"},
	{"failed to authenticate", "authentication-failure"}, {"auth failed", "authentication-failure"},
	{"rejected by socks5", "socks-rejected"}, {"proxy/socks: server rejects", "socks-rejected"},
	{"proxy/socks: connection ends", "socks-connection-ended"}, {"proxy/vmess/outbound: tunneling request", "vmess-request-started"},
	{"actively refused", "tcp-refused"}, {"connection refused", "tcp-refused"},
	{"forbidden by its access permissions", "socket-access-denied"}, {"network is unreachable", "network-unreachable"},
	{"i/o timeout", "io-timeout"}, {"context deadline exceeded", "deadline"}, {"connection reset", "connection-reset"},
	{"failed to find an available destination", "outbound-destinations-exhausted"},
	{"transport/internet/tcp: dialing", "tcp-dial-attempt"}, {"failed to process outbound traffic", "outbound-failure"},
}

// Never write raw log text, arbitrary error strings, proxy credentials or addresses.
func markers(raw string) []string {
	seen := map[string]bool{}
	var result []string
	for _, line := range strings.Split(strings.ToLower(raw), "\n") {
		for _, sig := range signatures {
			if !seen[sig.label] && strings.Contains(line, sig.fragment) {
				seen[sig.label] = true
				result = append(result, sig.label)
			}
		}
	}
	return result
}

type limitedLog struct{ data bytes.Buffer }

func (l *limitedLog) Write(p []byte) (int, error) {
	n := len(p)
	if room := (512 << 10) - l.data.Len(); room > 0 {
		l.data.Write(p[:min(n, room)])
	}
	return n, nil
}

func runtimePaths() (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	// Require the running client and core to agree on the installation directory.
	script := `[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$session=(Get-Process -Id $PID).SessionId
$clients=@(Get-Process v2rayN -ErrorAction SilentlyContinue | Where-Object {$_.SessionId -eq $session})
if($clients.Count -ne 1 -or !$clients[0].Path){exit 1}
$root=Split-Path -LiteralPath $clients[0].Path
$expected=Join-Path $root 'bin\xray\xray.exe'
$cores=@(Get-CimInstance Win32_Process -Filter "Name='xray.exe'" | Where-Object {$_.SessionId -eq $session -and $_.ExecutablePath -eq $expected})
if($cores.Count -ne 1){exit 1}
Write-Output $root`
	out, err := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return "", "", errors.New("cannot-identify-running-v2rayN-and-Xray")
	}
	root := strings.TrimSpace(string(out))
	return root, filepath.Join(root, "bin", "xray", "xray.exe"), nil
}

func liveProxy(config obj) (*url.URL, error) {
	items, _ := config["inbounds"].([]any)
	for _, v := range items {
		i := object(v)
		if i["protocol"] != "mixed" && i["protocol"] != "socks" {
			continue
		}
		host, _ := i["listen"].(string)
		switch host {
		case "", "localhost", "0.0.0.0":
			host = "127.0.0.1"
		case "::":
			host = "::1"
		}
		if !net.ParseIP(host).IsLoopback() {
			continue
		}
		port, _ := i["port"].(float64)
		if port < 1 || port > 65535 || float64(int(port)) != port {
			continue
		}
		u := &url.URL{Scheme: "socks5", Host: net.JoinHostPort(host, strconv.Itoa(int(port)))}
		settings := object(i["settings"])
		if settings["auth"] == "password" {
			accounts, _ := settings["accounts"].([]any)
			if len(accounts) == 0 {
				continue
			}
			a := object(accounts[0])
			name, _ := a["user"].(string)
			pass, _ := a["pass"].(string)
			u.User = url.UserPassword(name, pass)
		}
		return u, nil
	}
	return nil, errors.New("no-supported-loopback-inbound")
}

func trialConfig(config obj, port int, pass string) ([]byte, error) {
	items, _ := config["outbounds"].([]any)
	chain := false
	for _, v := range items {
		o := object(v)
		switch o["protocol"] {
		case "socks", "vmess", "vless", "trojan", "shadowsocks", "http", "freedom", "blackhole", "dns":
		default:
			return nil, errors.New("unsupported-outbound")
		}
		if o["tag"] == "proxy" && o["protocol"] != "freedom" && o["protocol"] != "blackhole" && o["protocol"] != "dns" {
			chain = true
		}
	}
	if !chain {
		return nil, errors.New("no-current-proxy-chain")
	}
	spec := obj{}
	for _, k := range []string{"outbounds", "dns", "fakedns", "policy"} {
		if v, ok := config[k]; ok {
			spec[k] = v
		}
	}
	routing := obj{}
	for k, v := range object(config["routing"]) {
		routing[k] = v
	}
	const tag = "cc-isolated-route-trace"
	rules, _ := routing["rules"].([]any)
	routing["rules"] = append([]any{obj{"type": "field", "inboundTag": []string{tag}, "outboundTag": "proxy"}}, rules...)
	spec["routing"] = routing
	spec["log"] = obj{"loglevel": "debug", "dnsLog": true}
	spec["inbounds"] = []obj{{"tag": tag, "protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": obj{"auth": "password", "accounts": []obj{{"user": "trace", "pass": pass}}}}}
	return json.Marshal(spec)
}

func isolated(root, exe string, cfg obj, target string, budget time.Duration, r *report) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return errors.New("local-port-unavailable")
	}
	port := listener.Addr().(*net.TCPAddr).Port
	var secret [24]byte
	rand.Read(secret[:])
	pass := hex.EncodeToString(secret[:])
	data, err := trialConfig(cfg, port, pass)
	listener.Close()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget+15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "run", "-format", "json", "-c", "stdin:")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Join(root, "bin"))
	cmd.Stdin = bytes.NewReader(data)
	log := &limitedLog{}
	cmd.Stdout = log
	cmd.Stderr = log
	if err = cmd.Start(); err != nil {
		return errors.New("isolated-core-start-failed")
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done; r.Markers = markers(log.data.String()) }()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return errors.New("isolated-config-rejected")
		default:
		}
		c, e := net.DialTimeout("tcp4", addr, 120*time.Millisecond)
		if e == nil {
			c.Close()
			r.Isolated = probe(&url.URL{Scheme: "socks5", Host: addr, User: url.UserPassword("trace", pass)}, target, budget)
			select {
			case <-done:
				return errors.New("isolated-core-exited")
			case <-time.After(1500 * time.Millisecond):
			}
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("isolated-core-not-listening")
}
func run(r *report) error {
	root, exe, err := runtimePaths()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(root, "binConfigs", "config.json"))
	var cfg obj
	if err != nil || json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &cfg) != nil {
		return errors.New("cannot-read-runtime-config")
	}
	u, err := liveProxy(cfg)
	if err != nil {
		return err
	}
	r.Live = probe(u, endpoint, 25*time.Second)
	return isolated(root, exe, cfg, endpoint, 25*time.Second, r)
}
func main() {
	fmt.Println("保留当前防护。正在通过现有代理和临时 Xray 各检查一次 Google 连通性，约需一分钟。")
	r := report{}
	if err := run(&r); err != nil {
		r.Issue = err.Error()
	}
	data, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(data))
	self, _ := os.Executable()
	f, err := os.CreateTemp(filepath.Dir(self), "CC-route-trace-*.txt")
	if err != nil {
		f, err = os.CreateTemp("", "CC-route-trace-*.txt")
	}
	if err == nil {
		_, err = f.Write(data)
		closeErr := f.Close()
		if err == nil && closeErr == nil {
			fmt.Println("报告文件", f.Name())
		}
	}
	fmt.Println("按回车退出。")
	bufio.NewReader(os.Stdin).ReadString('\n')
}
