/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"net/netip"
	"path/filepath"
	"testing"
)

type failingBackend struct {
	applyErr error
}

func (b *failingBackend) Health() HealthResponse {
	return HealthResponse{Version: ProtocolVersion, ResultCode: ResultCodeOK, Ready: true, Enforcing: true}
}

func (b *failingBackend) ApplyPolicy(*ApplyPolicyRequest, uint64) error {
	return b.applyErr
}

func (b *failingBackend) RemovePolicy(string) error {
	return nil
}

func (b *failingBackend) QueryStats(string) QueryStatsResponse {
	return QueryStatsResponse{ResultCode: ResultCodeOK}
}

func TestControllerAppliesAndTracksGeneration(t *testing.T) {
	store, err := NewFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatalf("NewFileStore() failed: %v", err)
	}
	controller := NewController(store, NewNoopBackend())

	apply := controller.ApplyPolicy(&ApplyPolicyRequest{
		Version:      ProtocolVersion,
		TunnelName:   "controller-test",
		VPNDNS:       []netip.Addr{netip.MustParseAddr("10.0.0.5")},
		IncludedApps: []string{`C:\Program Files\App One\app1.exe`},
		EnableIPv4:   true,
		FailClosed:   true,
	})
	if apply.ResultCode != ResultCodeOK || apply.Generation == 0 {
		t.Fatalf("ApplyPolicy() returned unexpected response: %+v", apply)
	}

	stats := controller.QueryStats(&QueryStatsRequest{
		Version:    ProtocolVersion,
		TunnelName: "controller-test",
	})
	if stats.ResultCode != ResultCodeOK || !stats.Present || stats.Generation != apply.Generation || !stats.BackendApplied || stats.BackendEnforcing {
		t.Fatalf("QueryStats() returned unexpected response: %+v", stats)
	}
	if stats.ProxyTxBytes != 0 || stats.ProxyRxBytes != 0 {
		t.Fatalf("QueryStats() returned unexpected proxy byte counters: %+v", stats)
	}

	query := controller.QueryPolicy(&QueryPolicyRequest{
		Version:    ProtocolVersion,
		TunnelName: "controller-test",
	})
	if query.ResultCode != ResultCodeOK || !query.Present || !query.BackendApplied || query.BackendEnforcing {
		t.Fatalf("QueryPolicy() returned unexpected response: %+v", query)
	}

	remove := controller.RemovePolicy(&RemovePolicyRequest{
		Version:    ProtocolVersion,
		TunnelName: "controller-test",
	})
	if remove.ResultCode != ResultCodeOK {
		t.Fatalf("RemovePolicy() returned unexpected response: %+v", remove)
	}
}

func TestControllerPreservesBackendResultCode(t *testing.T) {
	store, err := NewFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatalf("NewFileStore() failed: %v", err)
	}
	controller := NewController(store, &failingBackend{applyErr: newResultError(ResultCodeDriverNotReady, "driver not ready")})

	response := controller.ApplyPolicy(&ApplyPolicyRequest{
		Version:      ProtocolVersion,
		TunnelName:   "controller-fail",
		VPNDNS:       []netip.Addr{netip.MustParseAddr("10.0.0.5")},
		IncludedApps: []string{`C:\Program Files\App One\app1.exe`},
		EnableIPv4:   true,
		FailClosed:   true,
	})
	if response.ResultCode != ResultCodeDriverNotReady {
		t.Fatalf("ApplyPolicy() returned wrong result code: %+v", response)
	}
	if response.Message == "" {
		t.Fatalf("ApplyPolicy() returned empty failure message: %+v", response)
	}
}
