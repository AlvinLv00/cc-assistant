// A bounded field experiment for an already active CC Assistant TUN policy.
package main

import (
	"bufio"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"

	"cc-assistant/wfp-guard/internal/guardid"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

//go:embed trial.ps1
var script string

func addresses(rules []*wf.Rule) []string {
	const xray = 1
	const sidecar = 2
	mask := map[netip.AddrPort]int{}
	for _, r := range rules {
		if r.Sublayer != guardid.Global || r.Layer != wf.LayerALEAuthConnectV4 || r.Name != "CC Assistant TUN Upstream" || r.Action != wf.ActionPermit || r.Persistent || r.Disabled || len(r.Conditions) != 4 {
			continue
		}
		var ip netip.Addr
		var app string
		var port uint16
		var proto uint8
		for _, m := range r.Conditions {
			if m.Op != wf.MatchTypeEqual {
				continue
			}
			switch m.Field {
			case wf.FieldIPRemoteAddress:
				ip, _ = m.Value.(netip.Addr)
			case wf.FieldIPRemotePort:
				port, _ = m.Value.(uint16)
			case wf.FieldALEAppID:
				app, _ = m.Value.(string)
			case wf.FieldIPProtocol:
				proto, _ = m.Value.(uint8)
			}
		}
		if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || port == 0 || proto != 6 {
			continue
		}
		ep := netip.AddrPortFrom(ip, port)
		switch strings.ToLower(filepath.Base(app)) {
		case "xray.exe":
			mask[ep] |= xray
		case "sing-box.exe", "sing-box-client.exe":
			mask[ep] |= sidecar
		}
	}
	seen := map[netip.Addr]bool{}
	var ips []string
	for ep, flags := range mask {
		if flags == xray|sidecar && !seen[ep.Addr()] {
			seen[ep.Addr()] = true
			ips = append(ips, ep.Addr().String())
		}
	}
	sort.Strings(ips)
	return ips
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "--peers" {
		s, err := wf.New(&wf.Options{Name: "CC Assistant first hop trial (read)"})
		if err != nil {
			return err
		}
		defer s.Close()
		r, err := s.Rules()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(addresses(r))
	}
	if len(os.Args) != 1 {
		return errors.New("unexpected argument")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("请右键选择「以管理员身份运行」")
	}
	fmt.Println("第一跳对照测试。保留助手防护，临时将已登记的 IPv4 第一跳指向物理网关，最长 90 秒。测试结束自动撤回。")
	fmt.Print("在故障测试机上按 Y 开始，其他输入退出：")
	input, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if !strings.EqualFold(strings.TrimSpace(input), "y") {
		return nil
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	report, err := os.CreateTemp(filepath.Dir(path), "CC-first-hop-result-*.txt")
	if err != nil {
		report, err = os.CreateTemp("", "CC-first-hop-result-*.txt")
	}
	if err != nil {
		return err
	}
	defer report.Close()
	units := utf16.Encode([]rune(script))
	data := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(data[2*i:], u)
	}
	cmd := exec.Command(filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(data))
	cmd.Env = append(os.Environ(), "CC_TRIAL_EXE="+path)
	fmt.Println("正在测试。结果文件", report.Name())
	out, err := cmd.Output()
	if _, writeErr := report.Write(out); writeErr != nil {
		return writeErr
	}
	fmt.Print(string(out))
	var summary struct{ Outcome string }
	if json.Unmarshal(out, &summary) == nil {
		switch summary.Outcome {
		case "responded-with-host-route":
			fmt.Println("临时指定第一跳网关后已收到 HTTP 204，测试路由已撤回。")
		case "still-offline-with-host-route":
			fmt.Println("临时指定第一跳网关后仍未通过，测试路由已撤回。")
		case "baseline-online-no-change", "different-baseline-no-change":
			fmt.Println("本次未复现相同超时，未改路由。")
		case "cleanup-unconfirmed-90s-lease":
			fmt.Println("未能确认全部测试路由已清除。临时路由设置了 90 秒有效期，请保留结果文件。")
		default:
			fmt.Println("本次未取得有效对照，请保留结果文件。")
		}
	}
	return err
}

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	if len(os.Args) == 1 {
		fmt.Println("按回车退出。")
		bufio.NewReader(os.Stdin).ReadString('\n')
	}
	if err != nil {
		os.Exit(1)
	}
}
