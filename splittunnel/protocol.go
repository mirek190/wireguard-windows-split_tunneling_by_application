/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"encoding/gob"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	PipePath        = `\\.\pipe\WireGuardSplitTunnel`
	ProtocolVersion = 1
)

type MessageType uint32

const (
	MessageTypeHealthRequest MessageType = iota + 1
	MessageTypeHealthResponse
	MessageTypeApplyPolicyRequest
	MessageTypeApplyPolicyResponse
	MessageTypeRemovePolicyRequest
	MessageTypeRemovePolicyResponse
	MessageTypeQueryPolicyRequest
	MessageTypeQueryPolicyResponse
	MessageTypeQueryStatsRequest
	MessageTypeQueryStatsResponse
)

type ResultCode uint32

const (
	ResultCodeOK ResultCode = iota
	ResultCodeDriverNotPresent
	ResultCodeDriverNotReady
	ResultCodeInvalidPath
	ResultCodeAppIDResolutionFailed
	ResultCodePolicyRejected
	ResultCodeVersionMismatch
	ResultCodeInternal
)

func (r ResultCode) String() string {
	switch r {
	case ResultCodeOK:
		return "ok"
	case ResultCodeDriverNotPresent:
		return "driver_not_present"
	case ResultCodeDriverNotReady:
		return "driver_not_ready"
	case ResultCodeInvalidPath:
		return "invalid_path"
	case ResultCodeAppIDResolutionFailed:
		return "appid_resolution_failed"
	case ResultCodePolicyRejected:
		return "policy_rejected"
	case ResultCodeVersionMismatch:
		return "version_mismatch"
	case ResultCodeInternal:
		return "internal"
	default:
		return "unknown"
	}
}

type ApplyPolicyRequest struct {
	Version       uint32
	TunnelName    string
	InterfaceLUID uint64
	InterfaceGUID windows.GUID
	VPNDNS        []netip.Addr
	IncludedApps  []string
	ProxyPID      uint32
	ProxyPort     uint16
	FailClosed    bool
	EnableIPv4    bool
	EnableIPv6    bool
}

type ApplyPolicyResponse struct {
	ResultCode ResultCode
	Generation uint64
	Message    string
}

type RemovePolicyRequest struct {
	Version    uint32
	TunnelName string
}

type RemovePolicyResponse struct {
	ResultCode ResultCode
	Message    string
}

type QueryPolicyRequest struct {
	Version    uint32
	TunnelName string
}

type QueryPolicyResponse struct {
	ResultCode       ResultCode
	Message          string
	Present          bool
	Generation       uint64
	IncludedApps     []string
	EnableIPv4       bool
	EnableIPv6       bool
	FailClosed       bool
	BackendApplied   bool
	BackendEnforcing bool
}

type QueryStatsRequest struct {
	Version    uint32
	TunnelName string
}

type QueryStatsResponse struct {
	ResultCode       ResultCode
	Message          string
	Present          bool
	Generation       uint64
	BackendApplied   bool
	BackendEnforcing bool
	MatchCount       uint64
	BlockCount       uint64
	ProxyActive      uint32
	ProxyTxBytes     uint64
	ProxyRxBytes     uint64
}

type HealthResponse struct {
	Version      uint32
	ResultCode   ResultCode
	DriverLoaded bool
	Ready        bool
	Enforcing    bool
	Backend      string
	Message      string
}

func BuildApplyPolicyRequest(cfg *conf.Config, luid winipcfg.LUID) (*ApplyPolicyRequest, error) {
	guid, err := luid.GUID()
	if err != nil {
		return nil, err
	}
	req := &ApplyPolicyRequest{
		Version:       ProtocolVersion,
		TunnelName:    cfg.Name,
		InterfaceLUID: uint64(luid),
		InterfaceGUID: *guid,
		VPNDNS:        append([]netip.Addr(nil), cfg.Interface.DNS...),
		IncludedApps:  append([]string(nil), cfg.Interface.IncludedApplications...),
		FailClosed:    true,
	}
	for _, peer := range cfg.Peers {
		for _, allowedip := range peer.AllowedIPs {
			if allowedip.Bits() != 0 || allowedip != allowedip.Masked() {
				continue
			}
			if allowedip.Addr().Is4() {
				req.EnableIPv4 = true
			} else if allowedip.Addr().Is6() {
				req.EnableIPv6 = true
			}
		}
	}
	return req, nil
}

func init() {
	gob.Register(ApplyPolicyRequest{})
	gob.Register(ApplyPolicyResponse{})
	gob.Register(RemovePolicyRequest{})
	gob.Register(RemovePolicyResponse{})
	gob.Register(QueryPolicyRequest{})
	gob.Register(QueryPolicyResponse{})
	gob.Register(QueryStatsRequest{})
	gob.Register(QueryStatsResponse{})
	gob.Register(HealthResponse{})
}
