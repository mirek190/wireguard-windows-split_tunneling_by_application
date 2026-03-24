/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"net"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestParseRedirectContextV4(t *testing.T) {
	var ctx redirectContextV4
	ctx.Family = windows.AF_INET
	ctx.Port = hton16(443)
	copy(ctx.Addr[:], net.ParseIP("203.0.113.10").To4())
	ctx.InterfaceLUID = 77

	destination, err := parseRedirectContext(structBytes(ctx))
	if err != nil {
		t.Fatalf("parseRedirectContext(v4) failed: %v", err)
	}
	if destination.network != "tcp4" || destination.address != "203.0.113.10:443" || uint64(destination.interfaceLUID) != 77 {
		t.Fatalf("unexpected v4 destination: %+v", destination)
	}
}

func TestParseRedirectContextV6(t *testing.T) {
	var ctx redirectContextV6
	ctx.Family = windows.AF_INET6
	ctx.Port = hton16(8443)
	copy(ctx.Addr[:], net.ParseIP("2001:db8::1").To16())
	ctx.InterfaceLUID = 88

	destination, err := parseRedirectContext(structBytes(ctx))
	if err != nil {
		t.Fatalf("parseRedirectContext(v6) failed: %v", err)
	}
	if destination.network != "tcp6" || destination.address != "[2001:db8::1]:8443" || uint64(destination.interfaceLUID) != 88 {
		t.Fatalf("unexpected v6 destination: %+v", destination)
	}
}

func TestParseRedirectContextRejectsInvalidBuffers(t *testing.T) {
	if _, err := parseRedirectContext(nil); err == nil {
		t.Fatal("expected error for empty context")
	}
	if _, err := parseRedirectContext([]byte{0x34, 0x12}); err == nil {
		t.Fatal("expected error for unsupported family")
	}

	var ctx redirectContextV4
	ctx.Family = windows.AF_INET
	short := structBytes(ctx)[:4]
	if _, err := parseRedirectContext(short); err == nil {
		t.Fatal("expected error for short ipv4 context")
	}
}

func TestValidateDestinationRejectsLoopbackToProxy(t *testing.T) {
	proxy := &LocalProxy{port: 13356}
	err := proxy.validateDestination(&proxyDestination{
		network: "tcp4",
		address: "127.0.0.1:13356",
	})
	if err == nil {
		t.Fatal("expected loopback self-destination to be rejected")
	}
}

func TestValidateDestinationAcceptsRemoteTarget(t *testing.T) {
	proxy := &LocalProxy{port: 13356}
	err := proxy.validateDestination(&proxyDestination{
		network: "tcp4",
		address: "203.0.113.10:443",
	})
	if err != nil {
		t.Fatalf("expected remote destination to be accepted: %v", err)
	}
}

func structBytes[T any](value T) []byte {
	return append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(&value)), unsafe.Sizeof(value))...)
}

func hton16(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}
