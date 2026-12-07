package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestRouteExceptionsDoNotWithdrawPermitsFromAHealthyTUN(t *testing.T) {
	const tun uint32 = 17
	const physical uint32 = 4
	rows := []interfaceRoute{{physical, 0, 0}, {tun, 0, 1}, {tun, 1 << 31, 1}}
	exceptions := map[netip.Addr]bool{}
	for _, sample := range tunSamples {
		raw := sample.address.As4()
		rows = append(rows, interfaceRoute{physical, binary.BigEndian.Uint32(raw[:]), 32})
		exceptions[sample.address] = true
	}
	choose := func(ip netip.Addr) (uint32, error) {
		if exceptions[ip] {
			return physical, nil
		}
		return tun, nil
	}
	for _, sample := range tunSamples {
		if got, _ := choose(sample.address); got == tun {
			t.Fatal("fixture must trigger the old kill switch")
		}
	}
	if got := tunnelRouteHalves(tun, rows, choose); !slices.Equal(got, []uint32{tun, tun}) {
		t.Fatal("withdrew active TUN", got)
	}
	for _, test := range []struct {
		routes []interfaceRoute
		best   func(netip.Addr) (uint32, error)
	}{
		{rows, func(netip.Addr) (uint32, error) { return physical, nil }},
		{rows, func(netip.Addr) (uint32, error) { return 0, errors.New("unavailable") }},
		{rows[:1], choose},
		{[]interfaceRoute{{tun, 0x01010101, 32}, {tun, 0x81010101, 32}}, choose},
	} {
		if got := tunnelRouteHalves(tun, test.routes, test.best); slices.Contains(got, tun) {
			t.Fatal("accepted a missing tunnel", got)
		}
	}
}

func TestWindowsReadsIPv4RoutingTable(t *testing.T) {
	rows, err := ipv4RouteTable()
	if err != nil || len(rows) == 0 {
		t.Fatal("Windows routing table unavailable", err)
	}
	found := false
	for _, r := range rows {
		if r.index != 0 && r.start == 0x7f000000 && r.bits == 8 {
			found = true
		}
	}
	if !found {
		t.Fatal("loopback route missing from native table")
	}
}
