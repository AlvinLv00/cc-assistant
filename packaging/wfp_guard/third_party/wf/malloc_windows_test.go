package wf

import (
	"testing"
	"unsafe"
)

func TestNativeStructAlignmentAfterVariableLengthFields(t *testing.T) {
	var a arena
	defer a.Dispose()
	for _, size := range []uintptr{1, 2, 3, 6, 14, slabSize - 1, slabSize} {
		a.Alloc(size) // Hostnames, binary App IDs and UTF-16 rule descriptions need not be word-sized.
		ptr := a.Alloc(unsafe.Sizeof(fwpmFilter0{}))
		if uintptr(ptr)%unsafe.Alignof(fwpmFilter0{}) != 0 {
			t.Fatalf("unaligned FWPM_FILTER0 after %d bytes", size)
		}
	}
}
