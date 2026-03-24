/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

const (
	driverPolicyMagic   = "WGSP"
	driverPolicyVersion = 1
)

const (
	driverPolicyFlagFailClosed = 1 << iota
	driverPolicyFlagEnableIPv4
	driverPolicyFlagEnableIPv6
)

type driverPolicyHeader struct {
	Magic            [4]byte
	Version          uint32
	TotalSize        uint32
	ReservedPadding0 uint32
	Generation       uint64
	InterfaceLUID    uint64
	ProxyPID         uint32
	ProxyPort        uint16
	Reserved0        uint16
	Flags            uint32
	AppCount         uint32
	DNSCount         uint32
	Reserved         uint32
	TunnelNameOffset uint32
	TunnelNameSize   uint32
	AppsOffset       uint32
	DNSOffset        uint32
}

type driverAppRecord struct {
	AppIDOffset uint32
	AppIDSize   uint32
}

type driverDNSRecord struct {
	Family uint16
	Length uint16
	Addr   [16]byte
}

func marshalDriverPolicy(request *ApplyPolicyRequest, generation uint64) ([]byte, error) {
	if request == nil {
		return nil, fmt.Errorf("missing split-tunnel policy request")
	}

	appRecords := make([]driverAppRecord, len(request.IncludedApps))
	dnsRecords := make([]driverDNSRecord, len(request.VPNDNS))
	payload := bytes.NewBuffer(nil)

	tunnelNameBytes := utf16Bytes(request.TunnelName)
	tunnelNameOffset, err := writePayload(payload, tunnelNameBytes)
	if err != nil {
		return nil, err
	}

	for i, app := range request.IncludedApps {
		appID, err := resolveAppID(app)
		if err != nil {
			return nil, fmt.Errorf("unable to resolve split-tunnel app id for %q: %w", app, err)
		}
		appIDOffset, err := writePayload(payload, appID)
		if err != nil {
			return nil, err
		}
		appRecords[i] = driverAppRecord{
			AppIDOffset: appIDOffset,
			AppIDSize:   uint32(len(appID)),
		}
	}

	for i, addr := range request.VPNDNS {
		record, err := marshalDriverDNSRecord(addr)
		if err != nil {
			return nil, err
		}
		dnsRecords[i] = record
	}

	headerSize := uint32(binary.Size(driverPolicyHeader{}))
	appsOffset := headerSize + uint32(payload.Len())
	dnsOffset := appsOffset + uint32(len(appRecords))*uint32(binary.Size(driverAppRecord{}))

	header := driverPolicyHeader{
		Version:          driverPolicyVersion,
		Generation:       generation,
		InterfaceLUID:    request.InterfaceLUID,
		ProxyPID:         request.ProxyPID,
		ProxyPort:        request.ProxyPort,
		Flags:            driverPolicyFlags(request),
		AppCount:         uint32(len(appRecords)),
		DNSCount:         uint32(len(dnsRecords)),
		TunnelNameOffset: headerSize + tunnelNameOffset,
		TunnelNameSize:   uint32(len(tunnelNameBytes)),
		AppsOffset:       appsOffset,
		DNSOffset:        dnsOffset,
	}
	copy(header.Magic[:], []byte(driverPolicyMagic))

	buffer := bytes.NewBuffer(make([]byte, 0, int(headerSize)+payload.Len()+len(appRecords)*binary.Size(driverAppRecord{})+len(dnsRecords)*binary.Size(driverDNSRecord{})))
	if err := binary.Write(buffer, binary.LittleEndian, &header); err != nil {
		return nil, fmt.Errorf("unable to encode split-tunnel driver policy header: %w", err)
	}
	if _, err := buffer.Write(payload.Bytes()); err != nil {
		return nil, fmt.Errorf("unable to encode split-tunnel driver policy payload: %w", err)
	}
	for i := range appRecords {
		appRecords[i].AppIDOffset += headerSize
		if err := binary.Write(buffer, binary.LittleEndian, &appRecords[i]); err != nil {
			return nil, fmt.Errorf("unable to encode split-tunnel driver app record: %w", err)
		}
	}
	for i := range dnsRecords {
		if err := binary.Write(buffer, binary.LittleEndian, &dnsRecords[i]); err != nil {
			return nil, fmt.Errorf("unable to encode split-tunnel driver DNS record: %w", err)
		}
	}

	data := buffer.Bytes()
	binary.LittleEndian.PutUint32(data[8:12], uint32(len(data)))
	return data, nil
}

func marshalDriverTunnelRequest(tunnelName string) ([]byte, error) {
	if len(tunnelName) == 0 {
		return nil, fmt.Errorf("missing split-tunnel tunnel name")
	}

	nameBytes := utf16Bytes(tunnelName)
	headerSize := uint32(binary.Size(driverTunnelRequest{}))
	header := driverTunnelRequest{
		Version:          driverPolicyVersion,
		TotalSize:        headerSize + uint32(len(nameBytes)),
		TunnelNameOffset: headerSize,
		TunnelNameSize:   uint32(len(nameBytes)),
	}

	buffer := bytes.NewBuffer(make([]byte, 0, int(header.TotalSize)))
	if err := binary.Write(buffer, binary.LittleEndian, &header); err != nil {
		return nil, fmt.Errorf("unable to encode split-tunnel driver tunnel request header: %w", err)
	}
	if _, err := buffer.Write(nameBytes); err != nil {
		return nil, fmt.Errorf("unable to encode split-tunnel driver tunnel request payload: %w", err)
	}
	return buffer.Bytes(), nil
}

func writePayload(buffer *bytes.Buffer, data []byte) (uint32, error) {
	offset := uint32(buffer.Len())
	if _, err := buffer.Write(data); err != nil {
		return 0, fmt.Errorf("unable to encode split-tunnel driver payload: %w", err)
	}
	return offset, nil
}

func utf16Bytes(value string) []byte {
	encoded := utf16.Encode([]rune(value + "\x00"))
	bytes := make([]byte, 2*len(encoded))
	for i, word := range encoded {
		binary.LittleEndian.PutUint16(bytes[2*i:], word)
	}
	return bytes
}

func driverPolicyFlags(request *ApplyPolicyRequest) uint32 {
	var flags uint32
	if request.FailClosed {
		flags |= driverPolicyFlagFailClosed
	}
	if request.EnableIPv4 {
		flags |= driverPolicyFlagEnableIPv4
	}
	if request.EnableIPv6 {
		flags |= driverPolicyFlagEnableIPv6
	}
	return flags
}

func marshalDriverDNSRecord(addr netip.Addr) (driverDNSRecord, error) {
	if !addr.IsValid() {
		return driverDNSRecord{}, fmt.Errorf("invalid split-tunnel DNS address")
	}
	record := driverDNSRecord{Length: 16}
	if addr.Is4() {
		record.Family = windows.AF_INET
	} else {
		record.Family = windows.AF_INET6
	}
	record.Addr = addr.As16()
	return record, nil
}

func unmarshalDriverStatsResponse(data []byte) (*driverStatsResponse, error) {
	if len(data) < binary.Size(driverStatsResponse{}) {
		return nil, fmt.Errorf("split-tunnel driver stats response too small")
	}
	var response driverStatsResponse
	if err := binary.Read(bytes.NewReader(data[:binary.Size(driverStatsResponse{})]), binary.LittleEndian, &response); err != nil {
		return nil, fmt.Errorf("unable to decode split-tunnel driver stats response: %w", err)
	}
	if response.Version != 0 && response.Version != driverPolicyVersion {
		return nil, fmt.Errorf("unsupported split-tunnel driver stats version %d", response.Version)
	}
	return &response, nil
}
