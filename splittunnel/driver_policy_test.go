/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

func TestMarshalDriverPolicy(t *testing.T) {
	request := &ApplyPolicyRequest{
		Version:       ProtocolVersion,
		TunnelName:    "wg-test",
		InterfaceLUID: 42,
		InterfaceGUID: windows.GUID{Data1: 7},
		VPNDNS: []netip.Addr{
			netip.MustParseAddr("10.0.0.2"),
			netip.MustParseAddr("fd00::53"),
		},
		IncludedApps: []string{
			`C:\Windows\System32\notepad.exe`,
			`C:\Windows\System32\cmd.exe`,
		},
		ProxyPID:   1234,
		ProxyPort:  5454,
		FailClosed: true,
		EnableIPv4: true,
		EnableIPv6: true,
	}

	data, err := marshalDriverPolicy(request, 9)
	if err != nil {
		t.Fatalf("marshalDriverPolicy() failed: %v", err)
	}

	var header driverPolicyHeader
	if err := binary.Read(bytes.NewReader(data[:binary.Size(driverPolicyHeader{})]), binary.LittleEndian, &header); err != nil {
		t.Fatalf("unable to decode header: %v", err)
	}
	if string(header.Magic[:]) != driverPolicyMagic {
		t.Fatalf("unexpected header magic: %q", header.Magic)
	}
	if header.Version != driverPolicyVersion {
		t.Fatalf("unexpected driver policy version: %d", header.Version)
	}
	if header.TotalSize != uint32(len(data)) {
		t.Fatalf("unexpected total size: got %d want %d", header.TotalSize, len(data))
	}
	if header.Generation != 9 || header.InterfaceLUID != 42 || header.ProxyPID != 1234 || header.ProxyPort != 5454 {
		t.Fatalf("unexpected header identity fields: %+v", header)
	}
	if header.Flags != driverPolicyFlagFailClosed|driverPolicyFlagEnableIPv4|driverPolicyFlagEnableIPv6 {
		t.Fatalf("unexpected flags: %#x", header.Flags)
	}
	if header.AppCount != 2 || header.DNSCount != 2 {
		t.Fatalf("unexpected counts: %+v", header)
	}
	if header.TunnelNameOffset < uint32(binary.Size(driverPolicyHeader{})) || header.TunnelNameSize == 0 {
		t.Fatalf("unexpected tunnel name offset/size: %+v", header)
	}
	if header.AppsOffset <= header.TunnelNameOffset || header.DNSOffset <= header.AppsOffset {
		t.Fatalf("unexpected offsets: %+v", header)
	}

	appsOffset := int(header.AppsOffset)
	var firstApp driverAppRecord
	if err := binary.Read(bytes.NewReader(data[appsOffset:appsOffset+binary.Size(driverAppRecord{})]), binary.LittleEndian, &firstApp); err != nil {
		t.Fatalf("unable to decode first app record: %v", err)
	}
	if firstApp.AppIDOffset == 0 || firstApp.AppIDSize == 0 {
		t.Fatalf("unexpected first app record: %+v", firstApp)
	}

	dnsOffset := int(header.DNSOffset)
	var firstDNS driverDNSRecord
	if err := binary.Read(bytes.NewReader(data[dnsOffset:dnsOffset+binary.Size(driverDNSRecord{})]), binary.LittleEndian, &firstDNS); err != nil {
		t.Fatalf("unable to decode first dns record: %v", err)
	}
	if firstDNS.Family != windows.AF_INET || firstDNS.Length != 16 {
		t.Fatalf("unexpected first dns record: %+v", firstDNS)
	}
}

func TestMarshalDriverTunnelRequest(t *testing.T) {
	data, err := marshalDriverTunnelRequest("wg-test")
	if err != nil {
		t.Fatalf("marshalDriverTunnelRequest() failed: %v", err)
	}

	var request driverTunnelRequest
	if err := binary.Read(bytes.NewReader(data[:binary.Size(driverTunnelRequest{})]), binary.LittleEndian, &request); err != nil {
		t.Fatalf("unable to decode tunnel request: %v", err)
	}
	if request.Version != driverPolicyVersion {
		t.Fatalf("unexpected tunnel request version: %d", request.Version)
	}
	if request.TotalSize != uint32(len(data)) {
		t.Fatalf("unexpected tunnel request total size: got %d want %d", request.TotalSize, len(data))
	}
	if request.TunnelNameOffset != uint32(binary.Size(driverTunnelRequest{})) || request.TunnelNameSize == 0 {
		t.Fatalf("unexpected tunnel request offsets: %+v", request)
	}
}

func TestUnmarshalDriverStatsResponse(t *testing.T) {
	encoded := bytes.NewBuffer(nil)
	expected := driverStatsResponse{
		Version:    driverPolicyVersion,
		Flags:      driverStatsFlagPresent | driverStatsFlagApplied,
		Generation: 11,
	}
	if err := binary.Write(encoded, binary.LittleEndian, &expected); err != nil {
		t.Fatalf("unable to encode expected stats response: %v", err)
	}

	response, err := unmarshalDriverStatsResponse(encoded.Bytes())
	if err != nil {
		t.Fatalf("unmarshalDriverStatsResponse() failed: %v", err)
	}
	if response.Version != expected.Version || response.Flags != expected.Flags || response.Generation != expected.Generation {
		t.Fatalf("unexpected stats response: %+v", response)
	}
}
