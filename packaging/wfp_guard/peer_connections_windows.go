package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// Read TCP_TABLE_OWNER_PID_CONNECTIONS. Keep only established connections to
// previously authorized endpoints that are about to be retired.
func connectedPeerOwners(ipv6 bool, candidates map[netip.AddrPort][]globalPeer, sidecar string) (map[globalPeer]bool, error) {
	family, rowSize := uintptr(windows.AF_INET), 24
	addrOffset, addrSize, portOffset, stateOffset := 12, 4, 16, 0
	if ipv6 {
		family, rowSize = windows.AF_INET6, 56
		addrOffset, addrSize, portOffset, stateOffset = 24, 16, 44, 48
	}
	size := uint32(16 * 1024)
	for size >= 4 && size <= 32<<20 {
		table := make([]byte, size)
		code, _, _ := getExtendedTCPTable.Call(uintptr(unsafe.Pointer(&table[0])), uintptr(unsafe.Pointer(&size)), 0, family, 4, 0)
		if code == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if code != 0 {
			return nil, syscall.Errno(code)
		}
		count := binary.LittleEndian.Uint32(table[:4])
		if uint64(count)*uint64(rowSize)+4 > uint64(len(table)) {
			break
		}
		connected := map[globalPeer]bool{}
		for i := 0; i < int(count); i++ {
			row := table[4+i*rowSize : 4+(i+1)*rowSize]
			if binary.LittleEndian.Uint32(row[stateOffset:]) != 5 {
				continue
			} // MIB_TCP_STATE_ESTAB
			addr, _ := netip.AddrFromSlice(row[addrOffset : addrOffset+addrSize])
			remote := netip.AddrPortFrom(addr.Unmap(), binary.BigEndian.Uint16(row[portOffset:]))
			pid := binary.LittleEndian.Uint32(row[rowSize-4:])
			for _, peer := range candidates[remote] {
				if connected[peer] {
					continue
				}
				handle := openImage(pid, peer.Core)
				if handle == 0 && sidecar != "" {
					handle = openImage(pid, sidecar)
				}
				if handle != 0 {
					connected[peer] = true
					windows.CloseHandle(handle)
				}
			}
		}
		return connected, nil
	}
	return nil, errors.New("无法完整读取 Windows TCP 连接表")
}
