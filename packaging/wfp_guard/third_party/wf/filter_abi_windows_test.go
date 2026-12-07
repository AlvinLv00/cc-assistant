package wf

import (
	"testing"
	"unsafe"
)

// Windows SDK FWPM_FILTER0 layout on Win64. Windows returns filterId and
// effectiveWeight after the aligned context union and the reserved pointer.
func TestFilterReadbackLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("Win64 layout")
	}
	var f fwpmFilter0
	got := [...]uintptr{unsafe.Offsetof(f.Reserved), unsafe.Offsetof(f.FilterID), unsafe.Offsetof(f.EffectiveWeight), unsafe.Sizeof(f)}
	want := [...]uintptr{168, 176, 184, 200}
	if got != want {
		t.Fatalf("reserved, filter ID, effective weight, struct size: got %v, want %v", got, want)
	}
}
