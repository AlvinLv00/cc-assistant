package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type peerLookup func(context.Context, string, string) ([]netip.Addr, error)

// Each attempt has its own deadline. A timeout through TUN must leave time
// for a lookup over an already permitted LAN connection.
func refreshedUpstreams(peers []globalPeer, system, lan peerLookup) ([]globalPeer, bool) {
	if current := resolveUpstreams(peers, system); len(current) > 0 {
		return current, false
	}
	recovered := resolveUpstreams(peers, lan)
	return recovered, len(recovered) != 0
}

type lanResolver struct {
	index   uint32
	address netip.Addr
}

func registeredLANResolvers(plan globalPlan) ([]lanResolver, error) {
	var size uint32 = 15000
	var adapters *windows.IpAdapterAddresses
	for {
		if size == 0 || size > 4<<20 {
			return nil, errors.New("网络接口信息过大")
		}
		buf := make([]byte, size)
		adapters = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, 0, 0, adapters, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}
		break
	}
	var servers []lanResolver
	for a := adapters; a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfIndex == plan.Interface ||
			(a.IfType != windows.IF_TYPE_ETHERNET_CSMACD && a.IfType != windows.IF_TYPE_IEEE80211) {
			continue
		}
		// Match the LUID as well as the index to reject recycled adapter IDs.
		luid, err := interfaceLUID(a.IfIndex)
		if err != nil {
			continue
		}
		enrolled := false
		for _, route := range plan.Local {
			if route.Interface == a.IfIndex && route.luid == luid {
				enrolled = true
				break
			}
		}
		if !enrolled {
			continue
		}
		for ns := a.FirstDnsServerAddress; ns != nil; ns = ns.Next {
			if ns.Address.Sockaddr == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ns.Address.IP())
			addr = addr.Unmap()
			if ok && addr.Is4() && addr.IsPrivate() {
				servers = append(servers, lanResolver{a.IfIndex, addr})
			}
		}
	}
	return servers, nil
}

func (s lanResolver) lookup(ctx context.Context, network, name string) ([]netip.Addr, error) {
	dialer := net.Dialer{Control: func(_, _ string, conn syscall.RawConn) error {
		return bindInterface(conn, s.index)
	}}
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, protocol, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, protocol+"4", netip.AddrPortFrom(s.address, 53).String())
	}}
	return resolver.LookupNetIP(ctx, network, strings.TrimSuffix(name, ".")+".")
}

func (w *tunWatcher) lookupFirstHopLAN(ctx context.Context, network, name string) ([]netip.Addr, error) {
	servers, err := registeredLANResolvers(w.plan)
	if err != nil {
		return nil, err
	}
	for _, server := range servers {
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		addresses, err := server.lookup(attempt, network, name)
		cancel()
		if err == nil && len(addresses) > 0 {
			return addresses, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.New("登记网卡的局域网 DNS 未能解析代理前置")
}
