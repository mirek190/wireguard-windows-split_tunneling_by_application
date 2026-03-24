//go:build windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestLiveDriverApplyPolicy(t *testing.T) {
	if os.Getenv("WGSPLIT_LIVE_DRIVER") != "1" {
		t.Skip("set WGSPLIT_LIVE_DRIVER=1 to run against a live driver")
	}

	backend := &DriverBackend{}
	handle, err := backend.openDriver()
	if err != nil {
		t.Fatalf("openDriver: %v", err)
	}
	defer windows.CloseHandle(handle)

	request := &ApplyPolicyRequest{
		TunnelName:    "live-test",
		InterfaceLUID: 1,
		IncludedApps:  []string{`C:\Program Files\VideoLAN\VLC\vlc.exe`},
		VPNDNS:        []netip.Addr{netip.MustParseAddr("10.6.0.1")},
		FailClosed:    true,
		EnableIPv4:    true,
	}
	payload, err := marshalDriverPolicy(request, 1)
	if err != nil {
		t.Fatalf("marshalDriverPolicy: %v", err)
	}
	var header driverPolicyHeader
	if err := binary.Read(bytes.NewReader(payload[:binary.Size(driverPolicyHeader{})]), binary.LittleEndian, &header); err != nil {
		t.Fatalf("decode header: %v", err)
	}
	t.Logf("header: magic=%q version=%d total=%d tunnelOff=%d tunnelSize=%d appsOff=%d dnsOff=%d appCount=%d dnsCount=%d proxyPID=%d proxyPort=%d flags=%#x",
		header.Magic, header.Version, header.TotalSize, header.TunnelNameOffset, header.TunnelNameSize, header.AppsOffset, header.DNSOffset, header.AppCount, header.DNSCount, header.ProxyPID, header.ProxyPort, header.Flags)

	var scratch [1]byte
	err = backend.deviceIoControl(handle, driverIoctlApplyPolicy, payload, scratch[:])
	if err != nil {
		t.Fatalf("apply policy ioctl %#x failed: %T %v", driverIoctlApplyPolicy, err, err)
	}

	statsPayload, err := marshalDriverTunnelRequest("live-test")
	if err != nil {
		t.Fatalf("marshalDriverTunnelRequest(stats): %v", err)
	}
	output := make([]byte, 64)
	err = backend.deviceIoControl(handle, driverIoctlQueryStats, statsPayload, output)
	if err != nil {
		t.Fatalf("query stats ioctl %#x failed: %T %v", driverIoctlQueryStats, err, err)
	}
	stats, err := unmarshalDriverStatsResponse(output)
	if err != nil {
		t.Fatalf("unmarshalDriverStatsResponse: %v", err)
	}
	t.Logf("stats: version=%d flags=%#x generation=%d matches=%d blocks=%d", stats.Version, stats.Flags, stats.Generation, stats.MatchCount, stats.BlockCount)
	if stats.Flags&driverStatsFlagPresent == 0 || stats.Flags&driverStatsFlagApplied == 0 {
		t.Fatalf("driver did not report applied policy after apply: %+v", stats)
	}

	removePayload, err := marshalDriverTunnelRequest("live-test")
	if err != nil {
		t.Fatalf("marshalDriverTunnelRequest: %v", err)
	}
	err = backend.deviceIoControl(handle, driverIoctlRemovePolicy, removePayload, scratch[:])
	if err != nil {
		t.Fatalf("remove policy ioctl %#x failed: %T %v", driverIoctlRemovePolicy, err, err)
	}
}
