// CC Assistant's persistent, application-scoped WFP filters.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

const label = "CC Assistant AgentRoute WFP"

var sublayer = wf.SublayerID(windows.GUID{Data1: 0xda57177b, Data2: 0x2907, Data3: 0x42ab,
	Data4: [8]byte{0x82, 0xcf, 0xb9, 0xc7, 0xd0, 0x4a, 0xd7, 0x56}})

var layers = []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6}

type response struct {
	Paths         []string             `json:"paths"`
	Count         int                  `json:"count"`
	Error         string               `json:"error,omitempty"`
	Mode          string               `json:"mode,omitempty"`
	InterfaceLUID uint64               `json:"interfaceLuid,omitempty"`
	Denied        bool                 `json:"denied,omitempty"`
	Strict        bool                 `json:"strict,omitempty"`
	Upstream      bool                 `json:"upstream,omitempty"`
	Watching      bool                 `json:"watching,omitempty"`
	ProcessBound  bool                 `json:"processBound,omitempty"`
	Topology      *tunnelRouteEvidence `json:"topology,omitempty"`
	DropEvidence  string               `json:"dropEvidence,omitempty"`
}

func ruleID(path string, family int) wf.RuleID {
	hash := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", label, family, strings.ToLower(path))))
	var guid windows.GUID
	guid.Data1 = binary.BigEndian.Uint32(hash[0:4])
	guid.Data2 = binary.BigEndian.Uint16(hash[4:6])
	guid.Data3 = binary.BigEndian.Uint16(hash[6:8])
	copy(guid.Data4[:], hash[8:16])
	return wf.RuleID(guid)
}

func plannedRule(path, appID string, family int) *wf.Rule {
	return &wf.Rule{ID: ruleID(path, family), Name: label, Description: path,
		Sublayer: sublayer, Layer: layers[family], Action: wf.ActionBlock, Persistent: true, HardAction: true,
		Conditions: []*wf.Match{
			{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID},
			{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: uint32(wf.ConditionFlagIsLoopback)},
		},
	}
}

func owned(s *wf.Session) (map[wf.RuleID]*wf.Rule, error) {
	all, err := s.Rules()
	if err != nil {
		return nil, err
	}
	result := make(map[wf.RuleID]*wf.Rule)
	for _, rule := range all {
		if rule.Sublayer != sublayer || rule.Name != label || !filepath.IsAbs(rule.Description) {
			continue
		}
		for i, layer := range layers {
			if rule.ID == ruleID(rule.Description, i) && rule.Layer == layer {
				result[rule.ID] = rule
			}
		}
	}
	return result, nil
}

func report(rules map[wf.RuleID]*wf.Rule) response {
	result := response{Paths: []string{}, Count: len(rules)}
	seen := make(map[string]int)
	for _, rule := range rules {
		appID, err := wf.AppID(rule.Description)
		if err != nil {
			continue // Leave obsolete installations eligible for removal.
		}
		correctApp, correctLoopback := false, false
		for _, match := range rule.Conditions {
			if match.Field == wf.FieldALEAppID && match.Op == wf.MatchTypeEqual && match.Value == appID {
				correctApp = true
			}
			if match.Field == wf.FieldFlags && match.Op == wf.MatchTypeFlagsNoneSet && match.Value == uint32(wf.ConditionFlagIsLoopback) {
				correctLoopback = true
			}
		}
		if correctApp && correctLoopback && len(rule.Conditions) == 2 && rule.Persistent && !rule.Disabled && rule.HardAction && rule.Action == wf.ActionBlock {
			seen[rule.Description]++
		}
	}
	for path, count := range seen {
		if count == len(layers) {
			result.Paths = append(result.Paths, path)
		}
	}
	return result
}

func run(action string) (response, error) {
	s, err := wf.New(&wf.Options{Name: label})
	if err != nil {
		return response{}, err
	}
	defer s.Close()
	before, err := owned(s)
	if err != nil {
		return response{}, err
	}
	switch action {
	case "probe":
		return report(before), nil
	case "restore":
		for id := range before {
			if err := s.DeleteRule(id); err != nil {
				return response{}, err
			}
		}
		left, err := owned(s)
		if err != nil || len(left) > 0 {
			return response{}, errors.Join(err, errors.New("WFP rollback was not confirmed"))
		}
		return response{Paths: []string{}, Count: len(before)}, nil
	case "install":
		var paths []string
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 65536)).Decode(&paths); err != nil {
			return response{}, err
		}
		if len(paths) == 0 || len(paths) > 64 {
			return response{}, errors.New("expected between 1 and 64 executable paths")
		}
		var plan []*wf.Rule
		for _, path := range paths {
			if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".exe") {
				return response{}, errors.New("expected an absolute executable path")
			}
			appID, err := wf.AppID(path)
			if err != nil {
				return response{}, err
			}
			for i := range layers {
				rule := plannedRule(path, appID, i)
				if before[rule.ID] == nil {
					plan = append(plan, rule)
				}
			}
		}
		listed, err := s.Sublayers()
		if err != nil {
			return response{}, err
		}
		found := false
		for _, layer := range listed {
			if layer.ID == sublayer {
				if layer.Name != label || !layer.Persistent {
					return response{}, errors.New("WFP sublayer ownership does not match")
				}
				found = true
			}
		}
		if !found {
			if err := s.AddSublayer(&wf.Sublayer{ID: sublayer, Name: label, Persistent: true, Weight: 65530}); err != nil {
				return response{}, err
			}
		}
		var added []wf.RuleID
		rollback := func(reason error) error {
			for _, id := range added {
				if err := s.DeleteRule(id); err != nil {
					reason = errors.Join(reason, fmt.Errorf("WFP rollback: %w", err))
				}
			}
			return reason
		}
		for _, rule := range plan {
			if err := s.AddRule(rule); err != nil {
				return response{}, rollback(err)
			}
			added = append(added, rule.ID)
		}
		after, err := owned(s)
		if err != nil {
			return response{}, rollback(err)
		}
		result := report(after)
		for _, path := range paths {
			verified := false
			for _, current := range result.Paths {
				verified = verified || strings.EqualFold(path, current)
			}
			if !verified {
				return response{}, rollback(errors.New("IPv4 and IPv6 WFP filter readback was incomplete"))
			}
		}
		return result, nil
	default:
		return response{}, errors.New("expected probe, install, or restore")
	}
}

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	var result response
	var err error
	action := os.Args[1]
	var watcher *tunWatcher
	if action == "global-watch-install" || action == "global-watch-upgrade" || action == "global-watch-rebind" || action == "global-watch-refresh" {
		watcher = &tunWatcher{}
		defer watcher.close()
	}
	if action == "tun-probe" {
		err = runTunnelProbe()
	} else if action == "tun-topology" {
		result.Topology, err = readTunnelRoutes()
	} else if action == "cn-serve" {
		err = serveDomestic()
	} else if action == "cn-stop" {
		err = stopDomestic()
	} else if strings.HasPrefix(action, "global-") {
		result, err = runGlobal(action, watcher)
	} else {
		result, err = run(action)
	}
	if err != nil {
		if watcher != nil {
			watcher.close()
		}
		result.Error = err.Error()
		result.Denied = errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	writeErr := json.NewEncoder(os.Stdout).Encode(result)
	if err != nil {
		os.Exit(1)
	}
	if watcher != nil && writeErr == nil {
		watcher.run()
	}
}
