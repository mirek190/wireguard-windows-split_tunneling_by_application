/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestNamedPipeRoundTrip(t *testing.T) {
	path := fmt.Sprintf(`\\.\pipe\WireGuardSplitTunnelTest-%d`, time.Now().UnixNano())
	l := Listen(path)
	defer l.Close()
	store, err := NewFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatalf("NewFileStore() failed: %v", err)
	}
	server := NewServer(NewController(store, NewNoopBackend()))
	done := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		done <- server.ServeConn(conn)
	}()

	var client *Client
	for range 20 {
		client, err = DialPath(path)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("DialPath() failed: %v", err)
	}

	_, err = client.Health()
	if err != nil {
		t.Fatalf("Health() failed: %v", err)
	}
	_, err = client.ApplyPolicy(&ApplyPolicyRequest{
		Version:       ProtocolVersion,
		TunnelName:    "named-pipe-test",
		InterfaceLUID: 9,
		InterfaceGUID: windows.GUID{Data1: 2},
		VPNDNS:        []netip.Addr{netip.MustParseAddr("10.0.0.3")},
		IncludedApps:  []string{`C:\Program Files\App One\app1.exe`},
		FailClosed:    true,
		EnableIPv4:    true,
	})
	if err != nil {
		t.Fatalf("ApplyPolicy() failed: %v", err)
	}
	query, err := client.QueryPolicy("named-pipe-test")
	if err != nil {
		t.Fatalf("QueryPolicy() failed: %v", err)
	}
	if !query.Present {
		t.Fatal("expected named pipe policy to be stored")
	}

	if err := client.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWithStoreAndListener() failed: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("named pipe server did not finish")
	}
}
