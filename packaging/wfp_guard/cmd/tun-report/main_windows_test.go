package main

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"cc-assistant/wfp-guard/internal/guardid"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

func TestReportRecognizesLiveTunnelAndExcludesCutoff(t *testing.T) {
	rule := &wf.Rule{Sublayer: guardid.Global, Description: "tun:policy/0/0/tunnel", Action: wf.ActionPermit,
		Conditions: []*wf.Match{{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: uint64(17)}}}
	for _, name := range []string{"CC Assistant Internet Guard", "CC Assistant TUN Upstream"} {
		rule.Name = name
		if tunnelPermitLUID(rule) != 17 {
			t.Fatal("missed live interface permit", name)
		}
	}
	rule.Action = wf.ActionBlock
	if tunnelPermitLUID(rule) != 0 {
		t.Fatal("cutoff represented as active permit")
	}
}

func TestOwnsDeployedSublayer(t *testing.T) {
	id, err := windows.GUIDFromString("{4a802994-03ca-4181-8906-9d09bda8a0e3}")
	if err != nil || !owned(&wf.Rule{Sublayer: wf.SublayerID(id)}) || owned(&wf.Rule{}) {
		t.Fatal("incorrect deployed sublayer match", err)
	}
}

func TestIncidentRetainsUnknownFilterAndIdentifiesDeployedGuard(t *testing.T) {
	id, err := windows.GUIDFromString("{4a802994-03ca-4181-8906-9d09bda8a0e3}")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		rule  *wf.Rule
		owner string
	}{
		{nil, "unresolved"}, {&wf.Rule{}, "other-sublayer"}, {&wf.Rule{Sublayer: wf.SublayerID(id)}, "assistant-internet-guard"},
	} {
		d := coreDropDetail(c.rule, 312, true)
		if d.Owner != c.owner || d.FilterID != 312 || !d.CurrentEndpointPermit {
			t.Fatal(d)
		}
	}
}

func TestSocketsCompareSameAnonymizedEndpoint(t *testing.T) {
	a := aliases{}
	peer := a.endpoint(netip.MustParseAddrPort("198.51.100.7:443"))
	raw := " TCP  127.0.0.1:10808  0.0.0.0:0  LISTENING  42\n TCP  192.168.1.3:51022  198.51.100.7:443  SYN_SENT  42\n TCP  192.168.1.3:51023  198.51.100.7:443  ESTABLISHED  99\n"
	counts, listen := sockets(raw, map[string]string{"42": "xray.exe"}, 10808, a)
	if !listen || len(counts) != 1 || counts["xray.exe "+peer+" SYN_SENT"] != 1 || strings.Contains(peer, "198.") {
		t.Fatal(counts, listen, peer)
	}
	if _, ok := sockets(raw, map[string]string{"99": "sing-box.exe"}, 10808, a); ok {
		t.Fatal("trusted a different process's listener")
	}
	if _, ok := sockets(raw, map[string]string{"42": "xray.exe"}, 10809, a); ok {
		t.Fatal("trusted another port")
	}
}

func TestFailedProxyStopsAtLocalCONNECT(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(3 * time.Second))
	line := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			line <- ""
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		first, _ := bufio.NewReader(conn).ReadString('\n')
		line <- first
		fmt.Fprint(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
	}()
	got := proxyProbe(uint16(ln.Addr().(*net.TCPAddr).Port))
	if !strings.HasPrefix(<-line, "CONNECT www.gstatic.com:443 ") || !strings.Contains(got, "CONNECT") {
		t.Fatal(got)
	}
}
