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

func TestFileStorePersistsPolicies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore() failed: %v", err)
	}
	apply := store.ApplyPolicy(&ApplyPolicyRequest{
		Version:      ProtocolVersion,
		TunnelName:   "persisted",
		VPNDNS:       []netip.Addr{netip.MustParseAddr("10.0.0.4")},
		IncludedApps: []string{`C:\Program Files\App One\app1.exe`},
		EnableIPv4:   true,
		FailClosed:   true,
	})
	if apply.ResultCode != ResultCodeOK {
		t.Fatalf("ApplyPolicy() failed: %+v", apply)
	}

	reloaded, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(reload) failed: %v", err)
	}
	query := reloaded.QueryPolicy(&QueryPolicyRequest{
		Version:    ProtocolVersion,
		TunnelName: "persisted",
	})
	if query.ResultCode != ResultCodeOK || !query.Present {
		t.Fatalf("QueryPolicy() returned unexpected response: %+v", query)
	}
	if len(query.IncludedApps) != 1 || !query.EnableIPv4 || !query.FailClosed {
		t.Fatalf("persisted policy lost fields: %+v", query)
	}
}
