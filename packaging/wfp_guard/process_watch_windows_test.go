package main

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tailscale/wf"
)

func TestStaleTunnelCannotCarryTrafficAfterClientExit(t *testing.T) {
	plan := globalPlan{Mode: "tun", Interface: 4, Strict: true, Client: `C:\client\v2rayN.exe`,
		Peers: []globalPeer{{Address: netip.MustParseAddr("8.8.4.4"), Port: 443, Core: `C:\client\xray.exe`}}}
	all, err := globalRules(plan, 99, func(path string) (string, error) { return path, nil })
	if err != nil {
		t.Fatal(err)
	}
	var stopped []*wf.Rule
	for _, r := range all {
		if r.Persistent {
			stopped = append(stopped, r)
		}
	}
	if read := globalStatus(stopped); read.Mode != "tun" || !read.ProcessBound {
		t.Fatalf("invalid policy %+v", read)
	}
	for family, ip := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		for _, layer := range []wf.LayerID{layers[family], packetLayers[family]} {
			for _, iface := range []uint64{3, 99} {
				if plannedAction(stopped, layer, ip, iface, "browser", 443, 6) != wf.ActionBlock {
					t.Fatalf("stale permit on %s %d", layer, iface)
				}
			}
			if plannedAction(all, layer, ip, 99, "browser", 443, 6) != wf.ActionPermit {
				t.Fatal("healthy tunnel blocked")
			}
		}
	}
	if plannedAction(stopped, layers[0], "192.168.8.1", 3, "browser", 443, 6) != wf.ActionPermit {
		t.Fatal("LAN lost")
	}
}

func TestClientExitWithCoreStillRunning(t *testing.T) {
	system := filepath.Join(os.Getenv("SystemRoot"), "System32")
	image, err := os.ReadFile(filepath.Join(system, "cmd.exe"))
	if err != nil {
		t.Fatal(err)
	}
	client := filepath.Join(t.TempDir(), "v2rayN.exe")
	if err := os.WriteFile(client, image, 0700); err != nil {
		t.Fatal(err)
	}
	core := filepath.Join(system, "ping.exe")
	proc := exec.Command(client, "/d", "/c", core, "-n", "5", "127.0.0.1")
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { proc.Process.Kill(); proc.Wait() }()
	w := &processWatch{}
	defer w.close()
	plan := globalPlan{Client: client, Peers: []globalPeer{{Core: core}}}
	deadline := time.Now().Add(3 * time.Second)
	for {
		w.retry = time.Time{}
		if err = w.check(plan); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := proc.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	proc.Wait()
	if err := w.check(plan); err == nil {
		t.Fatal("client exit was missed")
	}
}

func TestRegisteredCoreExitAndRestart(t *testing.T) {
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	core := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	plan := globalPlan{Client: client, Peers: []globalPeer{{Core: core}}}
	var watch processWatch
	defer watch.close()
	start := func() *exec.Cmd {
		cmd := exec.Command(core, "/d", "/q")
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
		return cmd
	}
	first := start()
	if err := watch.check(plan); err != nil {
		t.Fatal(err)
	}
	first.Process.Kill()
	first.Wait()
	if err := watch.check(plan); err == nil {
		t.Fatal("terminated core retained permits")
	}
	start()
	watch.retry = time.Time{}
	if err := watch.check(plan); err != nil {
		t.Fatal("replacement core not enrolled", err)
	}
}
