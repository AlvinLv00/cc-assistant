package main

import (
	"errors"
	"fmt"
	"reflect"
	"time"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

var (
	ipHelper    = windows.NewLazySystemDLL("iphlpapi.dll")
	luidToGUID  = ipHelper.NewProc("ConvertInterfaceLuidToGuid")
	guidToLUID  = ipHelper.NewProc("ConvertInterfaceGuidToLuid")
	luidToIndex = ipHelper.NewProc("ConvertInterfaceLuidToIndex")
)

func adapterGUID(luid uint64) (windows.GUID, error) {
	var guid windows.GUID
	rc, _, _ := luidToGUID.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&guid)))
	if rc != 0 || guid == (windows.GUID{}) {
		return windows.GUID{}, errors.New("无法确认登记网卡身份")
	}
	return guid, nil
}

func originalAdapter(id windows.GUID) (index uint32, luid uint64, err error) {
	rc, _, _ := guidToLUID.Call(uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&luid)))
	if rc == 0 && luid != 0 {
		rc, _, _ = luidToIndex.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&index)))
		if rc == 0 && index != 0 {
			return index, luid, nil
		}
	}
	return 0, 0, errors.New("等待原 TUN 网卡恢复")
}

// The adapter name or a recycled interface number is never an identity.
func checkAdapter(id windows.GUID, index uint32, luid uint64) error {
	if err := tunnelTopology(index, luid); err != nil {
		return err
	}
	got, err := adapterGUID(luid)
	if err != nil || got != id {
		return errors.New("TUN 网卡身份已变化，需要重新登记")
	}
	return nil
}

func (w *tunWatcher) recoverAdapter() error {
	index, luid, err := originalAdapter(w.id)
	if err != nil {
		return err
	}
	return w.rebindOriginal(index, luid, func() error {
		if err := w.processes.check(w.plan); err != nil {
			return err
		}
		return checkAdapter(w.id, index, luid)
	})
}

func (w *tunWatcher) rebindOriginal(index uint32, luid uint64, validate func() error) error {
	if index == w.index && luid == w.luid {
		return nil
	}
	if w.session != nil || w.plan.Client == "" {
		return errors.New("未核实原 TUN 进程绑定")
	}
	if err := validate(); err != nil {
		return err
	}
	if luid != w.luid {
		// No dynamic permits exist. Keep the default block throughout the marker swap.
		s, err := wf.New(&wf.Options{Name: globalLabel, TransactionStartTimeout: time.Second})
		if err != nil {
			return err
		}
		defer s.Close()
		base, permitted, err := globalFilters(s.Rules)
		if err != nil {
			return err
		}
		status := globalStatus(base)
		if permitted || (status.InterfaceLUID != w.luid && status.InterfaceLUID != luid) {
			return errors.New("当前策略与原登记不一致，请核验系统规则")
		}
		replacements, err := tunnelRebindRules(base, luid)
		if err != nil {
			return err
		}
		if len(replacements) > 0 {
			var ids []wf.RuleID
			for _, r := range replacements {
				ids = append(ids, r.ID)
			}
			if err := s.ChangeRules(replacements, ids, validate); err != nil {
				return err
			}
		}
		verified, open, err := globalFilters(s.Rules)
		if err != nil {
			return err
		}
		if check := globalStatus(verified); open || !check.ProcessBound || check.InterfaceLUID != luid {
			return errors.New("原 TUN 网卡重新登记后读回失败")
		}
		for _, r := range w.rules {
			for _, c := range r.Conditions {
				if c.Field == wf.FieldIPLocalInterface {
					c.Value = luid
				}
			}
		}
	}
	w.index, w.luid, w.plan.Interface = index, luid, index
	return nil
}

// Process-bound policies need the tunnel permits as well as a first hop.
// Missing one layer must not be presented as a fully restored tunnel.
func activePermits(rules []*wf.Rule, status response) bool {
	if !hasUpstreamPath(rules) {
		return false
	}
	if !status.ProcessBound {
		return true
	}
	seen := map[wf.LayerID]bool{}
	for _, r := range rules {
		if r.Sublayer != globalSublayer || r.Name != tunUpstreamLabel || r.Disabled || r.Persistent ||
			r.Action != wf.ActionPermit || len(r.Conditions) != 1 || r.Weight != 90 {
			continue
		}
		c := r.Conditions[0]
		if c.Field == wf.FieldIPLocalInterface && c.Op == wf.MatchTypeEqual && c.Value == status.InterfaceLUID {
			seen[r.Layer] = true
		}
	}
	for i, layer := range layers {
		if !seen[layer] || !seen[packetLayers[i]] {
			return false
		}
	}
	return true
}

// WFP may enumerate conditions in another order. These permits use one
// condition per field, and every expected field, operation and value must match.
func sameMatches(expected, actual []*wf.Match) bool {
	if len(expected) != len(actual) {
		return false
	}
	for _, want := range expected {
		found := false
		for _, got := range actual {
			if reflect.DeepEqual(want, got) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func missingPermits(expected []*wf.Rule, read func(wf.RuleID) (*wf.Rule, error)) ([]*wf.Rule, error) {
	var missing []*wf.Rule
	for _, rule := range expected {
		actual, err := read(rule.ID)
		if err != nil {
			return nil, err
		}
		if actual == nil {
			missing = append(missing, rule)
			continue
		}
		if actual.Disabled || actual.Persistent || actual.Action != wf.ActionPermit ||
			actual.Sublayer != globalSublayer || actual.Name != tunUpstreamLabel || actual.Layer != rule.Layer ||
			actual.Weight != rule.Weight || !sameMatches(rule.Conditions, actual.Conditions) {
			return nil, errors.New("动态规则内容与登记不符，请核验系统规则")
		}
	}
	return missing, nil
}

func verifyGuardBase(s *wf.Session, luid uint64) error {
	base, _, err := globalFilters(s.Rules)
	if err != nil {
		return err
	}
	status := globalStatus(base)
	if status.Mode != "tun" || !status.Strict || !status.ProcessBound || status.InterfaceLUID != luid {
		return errors.New("全机阻断规则与登记不符，未自动放行")
	}
	return nil
}

func (w *tunWatcher) auditPermits() error {
	missing, err := missingPermits(w.rules, w.session.Rule)
	if err != nil {
		// A BFE restart can invalidate the old session. Only replace it if a
		// separate, working engine confirms every permit is gone and the base still exists.
		fresh, e := wf.New(&wf.Options{Name: globalLabel, TransactionStartTimeout: time.Second})
		if e != nil {
			return err
		}
		defer fresh.Close()
		absent, e := missingPermits(w.rules, fresh.Rule)
		if e != nil || len(absent) != len(w.rules) {
			return err
		}
		if e = verifyGuardBase(fresh, w.luid); e != nil {
			return e
		}
		w.session.Close()
		w.session = nil
		w.interrupted = time.Now()
		w.lookup = nil
		w.nextLookup = time.Time{}
		if err := w.refresh(); err != nil {
			return err
		}
		left, err := missingPermits(w.rules, w.session.Rule)
		if err != nil {
			return err
		}
		if len(left) > 0 {
			return errors.New("重建会话后仍缺少动态规则")
		}
		return nil
	}
	if len(missing) == 0 {
		return nil
	}
	err = repairMissing(w.rules, missing, w.session.Rule, func() error { return verifyGuardBase(w.session, w.luid) },
		func(delta []*wf.Rule) error { return w.session.ChangeRules(delta, nil, w.ready) })
	if err == nil {
		w.note("上游放行已修复", fmt.Sprintf("已补齐并核对 %d 条缺失的动态规则", len(missing)))
	}
	return err
}

func repairMissing(expected, missing []*wf.Rule, read func(wf.RuleID) (*wf.Rule, error), verify func() error, commit func([]*wf.Rule) error) error {
	if err := verify(); err != nil {
		return err
	}
	if err := commit(missing); err != nil {
		return err
	}
	left, err := missingPermits(expected, read)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return errors.New("补齐后仍缺少动态规则")
	}
	return nil
}
