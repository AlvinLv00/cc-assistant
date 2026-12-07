package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type interfaceRoute struct {
	index uint32
	start uint32
	bits  int
}

var getIPv4Routes = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpForwardTable")

func ipv4RouteTable() ([]interfaceRoute, error) {
	// MIB_IPFORWARDTABLE consists of the count followed by 14-DWORD rows.
	const rowSize = 56
	size := uint32(16384)
	for size >= 4 && size <= 32<<20 {
		buf := make([]byte, size)
		code, _, _ := getIPv4Routes.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if code == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if code != 0 {
			return nil, syscall.Errno(code)
		}
		count := binary.LittleEndian.Uint32(buf)
		if uint64(count)*rowSize+4 > uint64(len(buf)) {
			break
		}
		rows := make([]interfaceRoute, 0, count)
		for i := 0; i < int(count); i++ {
			row := buf[4+i*rowSize : 4+(i+1)*rowSize]
			bits, width := net.IPMask(row[4:8]).Size()
			if width == 32 && binary.LittleEndian.Uint32(row[20:]) != 2 { // exclude MIB_IPROUTE_TYPE_INVALID
				rows = append(rows, interfaceRoute{binary.LittleEndian.Uint32(row[16:]), binary.BigEndian.Uint32(row[:4]), bits})
			}
		}
		return rows, nil
	}
	return nil, errors.New("无法完整读取 Windows IPv4 路由表")
}

// A host exception for DNS, the VMess front, or a VPN probe must not revoke
// every tunnel permit. Sample the interiors of actual routed ranges locally.
// GetBestInterfaceEx resolves competing default routes and interface metrics.
func tunnelRouteHalves(index uint32, rows []interfaceRoute, best func(netip.Addr) (uint32, error)) []uint32 {
	const half = uint64(1) << 31
	bounds := []uint64{0, 1 << 24, half, 224 << 24, 1 << 32}
	var tunnel []interfaceRoute
	for _, row := range rows {
		start := uint64(row.start)
		bounds = append(bounds, start, start+(uint64(1)<<(32-row.bits)))
		if row.index == index && row.bits < 32 {
			tunnel = append(tunnel, row)
		}
	}
	slices.Sort(bounds)
	found := [2]uint32{}
	for i, start := range bounds[:len(bounds)-1] {
		end := bounds[i+1]
		if end-start <= 1 || start >= 224<<24 || found[start/half] != 0 {
			continue
		}
		mid := uint32(start + (end-start)/2)
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], mid)
		ip := netip.AddrFrom4(raw)
		if !publicIPv4(ip) {
			continue
		}
		for _, r := range tunnel {
			if uint64(mid) < uint64(r.start) || uint64(mid) >= uint64(r.start)+(uint64(1)<<(32-r.bits)) {
				continue
			}
			if chosen, err := best(ip); err == nil && chosen == index {
				found[start/half] = index
			}
			break
		}
		if found[0] != 0 && found[1] != 0 {
			break
		}
	}
	return found[:]
}

func effectiveTunnelRoutes(index uint32) ([]uint32, error) {
	rows, err := ipv4RouteTable()
	if err != nil {
		return nil, err
	}
	return tunnelRouteHalves(index, rows, bestInterface), nil
}
