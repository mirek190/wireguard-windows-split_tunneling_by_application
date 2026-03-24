/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

const (
	driverDeviceType = 0x8000

	driverMethodBuffered = 0
	driverAnyAccess      = 0
)

const (
	driverFunctionGetVersion = 0x800 + iota
	driverFunctionApplyPolicy
	driverFunctionRemovePolicy
	driverFunctionQueryStats
)

var (
	driverIoctlGetVersion   = driverCtlCode(driverFunctionGetVersion)
	driverIoctlApplyPolicy  = driverCtlCode(driverFunctionApplyPolicy)
	driverIoctlRemovePolicy = driverCtlCode(driverFunctionRemovePolicy)
	driverIoctlQueryStats   = driverCtlCode(driverFunctionQueryStats)
)

type driverVersionResponse struct {
	Version   uint32
	Flags     uint32
	WfpStatus uint32
	WfpStage  uint32
}

const (
	driverVersionFlagPolicyStore = 1 << iota
	driverVersionFlagStats
	driverVersionFlagEnforcing
)

type driverTunnelRequest struct {
	Version          uint32
	TotalSize        uint32
	TunnelNameOffset uint32
	TunnelNameSize   uint32
}

type driverStatsResponse struct {
	Version    uint32
	Flags      uint32
	Generation uint64
	MatchCount uint64
	BlockCount uint64
}

const (
	driverStatsFlagPresent = 1 << iota
	driverStatsFlagApplied
	driverStatsFlagEnforcing
)

func driverCtlCode(function uint32) uint32 {
	return (driverDeviceType << 16) | (driverAnyAccess << 14) | (function << 2) | driverMethodBuffered
}
