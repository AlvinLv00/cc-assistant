package wf

import (
	"golang.org/x/sys/windows"
	"syscall"
	"unsafe"
)

var filterGetByKey = windows.NewLazySystemDLL("fwpuclnt.dll").NewProc("FwpmFilterGetByKey0")

// Rule reads only the selected filter. A missing filter is distinct from an
// inaccessible engine: a failed query must never trigger a policy rewrite.
func (s *Session) Rule(id RuleID) (*Rule, error) {
	var obj *fwpmFilter0
	code, _, _ := filterGetByKey.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&obj)))
	if code == 0x80320003 { // FWP_E_FILTER_NOT_FOUND
		return nil, nil
	}
	if code != 0 {
		return nil, syscall.Errno(code)
	}
	defer fwpmFreeMemory0((*struct{})(unsafe.Pointer(&obj)))
	result, err := fromFilter0(&obj, 1, s.layerTypes)
	if err != nil {
		return nil, err
	}
	return result[0], nil
}
