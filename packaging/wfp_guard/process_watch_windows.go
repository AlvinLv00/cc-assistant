package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type processWatch struct {
	handles []windows.Handle
	retry   time.Time
}

func (p *processWatch) close() {
	for _, handle := range p.handles {
		windows.CloseHandle(handle)
	}
	p.handles = nil
}

func openImage(pid uint32, path string) windows.Handle {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err == nil {
		buf := make([]uint16, 32768)
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil &&
			strings.EqualFold(filepath.Clean(windows.UTF16ToString(buf[:n])), filepath.Clean(path)) {
			return h
		}
		windows.CloseHandle(h)
	}
	return 0
}

func (p *processWatch) discover(plan globalPlan) error {
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err != nil {
		return err
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var entries []windows.ProcessEntry32
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		entries = append(entries, e)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return err
	}
	var clientID uint32
	for _, entry := range entries {
		if !strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), filepath.Base(plan.Client)) {
			continue
		}
		var sid uint32
		if windows.ProcessIdToSessionId(entry.ProcessID, &sid) != nil || sid != session {
			continue
		}
		if h := openImage(entry.ProcessID, plan.Client); h != 0 {
			p.handles = append(p.handles, h)
			if clientID != 0 {
				return errors.New("登记目录有多个运行中的客户端，无法确定当前代理")
			}
			clientID = entry.ProcessID
		}
	}
	if clientID == 0 {
		return errors.New("登记的代理客户端已退出")
	}
	required := map[string]bool{}
	for _, peer := range plan.Peers {
		required[strings.ToLower(peer.Core)] = true
	}
	if plan.Sidecar != "" {
		required[strings.ToLower(plan.Sidecar)] = true
	}
	for _, entry := range entries {
		if entry.ParentProcessID != clientID {
			continue
		}
		for path := range required {
			if strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), filepath.Base(path)) {
				if h := openImage(entry.ProcessID, path); h != 0 {
					p.handles = append(p.handles, h)
					delete(required, path)
				}
			}
		}
	}
	for path := range required {
		return fmt.Errorf("当前客户端的 %s 代理内核未就绪", filepath.Base(path))
	}
	return nil
}

func (p *processWatch) check(plan globalPlan) error {
	if plan.Client == "" {
		return nil
	}
	if len(p.handles) == 0 {
		if time.Now().Before(p.retry) {
			return errors.New("等待登记的客户端和内核恢复")
		}
		p.retry = time.Now().Add(time.Second)
		if err := p.discover(plan); err != nil {
			p.close()
			return err
		}
	}
	for _, h := range p.handles {
		if state, err := windows.WaitForSingleObject(h, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
			p.close()
			return errors.New("登记的客户端或代理内核进程已结束")
		}
	}
	return nil
}
