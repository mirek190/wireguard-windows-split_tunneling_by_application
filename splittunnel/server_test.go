/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestClientServerRoundTrip(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	store, err := NewFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatalf("NewFileStore() failed: %v", err)
	}
	server := NewServer(NewController(store, NewNoopBackend()))
	done := make(chan error, 1)
	go func() {
		done <- server.ServeConn(serverConn)
	}()

	client := NewClient(clientConn)
	health, err := client.Health()
	if err != nil {
		t.Fatalf("Health() failed: %v", err)
	}
	if !health.Ready || health.DriverLoaded || health.Enforcing {
		t.Fatalf("unexpected health response: %+v", health)
	}

	response, err := client.ApplyPolicy(&ApplyPolicyRequest{
		Version:       ProtocolVersion,
		TunnelName:    "test-tunnel",
		InterfaceLUID: 7,
		InterfaceGUID: windows.GUID{Data1: 1},
		VPNDNS:        []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		IncludedApps:  []string{`C:\Program Files\App One\app1.exe`},
		FailClosed:    true,
		EnableIPv4:    true,
	})
	if err != nil {
		t.Fatalf("ApplyPolicy() failed: %v", err)
	}
	if response.Generation == 0 {
		t.Fatal("expected non-zero generation")
	}
	query, err := client.QueryPolicy("test-tunnel")
	if err != nil {
		t.Fatalf("QueryPolicy() failed: %v", err)
	}
	if !query.Present || len(query.IncludedApps) != 1 || !query.BackendApplied || query.BackendEnforcing {
		t.Fatalf("unexpected query response: %+v", query)
	}

	stats, err := client.QueryStats("test-tunnel")
	if err != nil {
		t.Fatalf("QueryStats() failed: %v", err)
	}
	if !stats.Present || !stats.BackendApplied || stats.BackendEnforcing || stats.Generation != response.Generation {
		t.Fatalf("unexpected stats response: %+v", stats)
	}
	if stats.ProxyTxBytes != 0 || stats.ProxyRxBytes != 0 {
		t.Fatalf("unexpected proxy byte counters: %+v", stats)
	}

	_, err = client.RemovePolicy("test-tunnel")
	if err != nil {
		t.Fatalf("RemovePolicy() failed: %v", err)
	}
	query, err = client.QueryPolicy("test-tunnel")
	if err != nil {
		t.Fatalf("QueryPolicy(after remove) failed: %v", err)
	}
	if query.Present {
		t.Fatal("expected policy to be removed")
	}

	if err := client.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("ServeConn() failed: %v", err)
	}
}
