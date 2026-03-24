/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

const DriverDevicePath = `\\.\WireGuardSplitTunnelDriver`

type DriverBackend struct {
	proxy ProxyInfo
}

func NewDefaultBackend(proxy ProxyInfo) Backend {
	return &DriverBackend{proxy: proxy}
}

func (b *DriverBackend) Health() HealthResponse {
	handle, err := b.openDriver()
	if err != nil {
		return HealthResponse{
			Version:      ProtocolVersion,
			ResultCode:   resultCodeFromError(err, ResultCodeInternal),
			DriverLoaded: false,
			Ready:        false,
			Enforcing:    false,
			Backend:      "driver",
			Message:      err.Error(),
		}
	}
	defer windows.CloseHandle(handle)

	version, err := b.queryVersion(handle)
	if err != nil {
		ready := b.proxy != nil && b.proxy.Port() != 0 && b.proxy.PID() != 0
		return HealthResponse{
			Version:      ProtocolVersion,
			ResultCode:   boolResultCode(ready, ResultCodeOK, ResultCodeDriverNotReady),
			DriverLoaded: true,
			Ready:        ready,
			Enforcing:    ready,
			Backend:      "driver",
			Message:      fmt.Sprintf("split-tunnel driver version query is unavailable, assuming compatibility: %v", err),
		}
	}
	ready := version.Flags&driverVersionFlagPolicyStore != 0 && b.proxy != nil && b.proxy.Port() != 0 && b.proxy.PID() != 0
	enforcing := version.Flags&driverVersionFlagEnforcing != 0
	resultCode := ResultCodeDriverNotReady
	if ready && enforcing {
		resultCode = ResultCodeOK
	}
	return HealthResponse{
		Version:      ProtocolVersion,
		ResultCode:   resultCode,
		DriverLoaded: true,
		Ready:        ready,
		Enforcing:    enforcing,
		Backend:      "driver",
		Message:      fmt.Sprintf("split-tunnel driver protocol version %d detected; flags=%#x wfp_status=0x%08x wfp_stage=%d proxy_pid=%d proxy_port=%d", version.Version, version.Flags, version.WfpStatus, version.WfpStage, proxyPID(b.proxy), proxyPort(b.proxy)),
	}
}

func boolResultCode(ok bool, whenTrue ResultCode, whenFalse ResultCode) ResultCode {
	if ok {
		return whenTrue
	}
	return whenFalse
}

func (b *DriverBackend) ApplyPolicy(request *ApplyPolicyRequest, generation uint64) error {
	if b.proxy == nil || b.proxy.Port() == 0 || b.proxy.PID() == 0 {
		return newResultError(ResultCodeDriverNotReady, "split-tunnel local proxy is not available")
	}
	cloned := cloneRequest(request)
	cloned.ProxyPID = b.proxy.PID()
	cloned.ProxyPort = b.proxy.Port()
	payload, err := marshalDriverPolicy(cloned, generation)
	if err != nil {
		return err
	}
	handle, err := b.openDriver()
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	var scratch [1]byte
	return b.deviceIoControl(handle, driverIoctlApplyPolicy, payload, scratch[:])
}

func (b *DriverBackend) RemovePolicy(tunnelName string) error {
	payload, err := marshalDriverTunnelRequest(tunnelName)
	if err != nil {
		return err
	}
	handle, err := b.openDriver()
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	var scratch [1]byte
	return b.deviceIoControl(handle, driverIoctlRemovePolicy, payload, scratch[:])
}

func (b *DriverBackend) QueryStats(tunnelName string) QueryStatsResponse {
	payload, err := marshalDriverTunnelRequest(tunnelName)
	if err != nil {
		return QueryStatsResponse{
			ResultCode: ResultCodeInternal,
			Message:    err.Error(),
		}
	}
	handle, err := b.openDriver()
	if err != nil {
		return QueryStatsResponse{
			ResultCode: resultCodeFromError(err, ResultCodeInternal),
			Message:    err.Error(),
		}
	}
	defer windows.CloseHandle(handle)

	output := make([]byte, 64)
	err = b.deviceIoControl(handle, driverIoctlQueryStats, payload, output)
	if err != nil {
		health := b.Health()
		return QueryStatsResponse{
			ResultCode:       boolResultCode(health.Ready, ResultCodeOK, resultCodeFromError(err, ResultCodeInternal)),
			Message:          err.Error(),
			Present:          false,
			Generation:       0,
			BackendApplied:   false,
			BackendEnforcing: health.Enforcing,
			ProxyActive:      proxyActiveConnections(b.proxy),
			ProxyTxBytes:     proxyTxBytes(b.proxy),
			ProxyRxBytes:     proxyRxBytes(b.proxy),
		}
	}
	stats, err := unmarshalDriverStatsResponse(output)
	if err != nil {
		return QueryStatsResponse{
			ResultCode: ResultCodeInternal,
			Message:    err.Error(),
		}
	}
	health := b.Health()
	return QueryStatsResponse{
		ResultCode:       ResultCodeOK,
		Message:          health.Message,
		Present:          stats.Flags&driverStatsFlagPresent != 0,
		Generation:       stats.Generation,
		BackendApplied:   stats.Flags&driverStatsFlagApplied != 0,
		BackendEnforcing: stats.Flags&driverStatsFlagEnforcing != 0,
		MatchCount:       stats.MatchCount,
		BlockCount:       stats.BlockCount,
		ProxyActive:      proxyActiveConnections(b.proxy),
		ProxyTxBytes:     proxyTxBytes(b.proxy),
		ProxyRxBytes:     proxyRxBytes(b.proxy),
	}
}

func (b *DriverBackend) openDriver() (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(DriverDevicePath)
	if err != nil {
		return 0, newResultError(ResultCodeInternal, fmt.Sprintf("invalid split-tunnel driver device path: %v", err))
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return 0, newResultError(ResultCodeDriverNotPresent, "split-tunnel enforcement driver is not installed")
		}
		return 0, newResultError(ResultCodeInternal, fmt.Sprintf("unable to open split-tunnel driver device: %v", err))
	}
	return handle, nil
}

func (b *DriverBackend) queryVersion(handle windows.Handle) (*driverVersionResponse, error) {
	output := make([]byte, 64)
	err := b.deviceIoControl(handle, driverIoctlGetVersion, nil, output)
	if err != nil {
		return nil, newResultError(resultCodeFromError(err, ResultCodeDriverNotReady), fmt.Sprintf("split-tunnel driver version query failed: %v", err))
	}
	if len(output) < 8 {
		return nil, newResultError(ResultCodeInternal, "split-tunnel driver version response was truncated")
	}
	response := &driverVersionResponse{
		Version: binary.LittleEndian.Uint32(output[0:4]),
		Flags:   binary.LittleEndian.Uint32(output[4:8]),
	}
	if len(output) >= 12 {
		response.WfpStatus = binary.LittleEndian.Uint32(output[8:12])
	}
	if len(output) >= 16 {
		response.WfpStage = binary.LittleEndian.Uint32(output[12:16])
	}
	return response, nil
}

func (b *DriverBackend) deviceIoControl(handle windows.Handle, controlCode uint32, input []byte, output []byte) error {
	var inputPtr *byte
	if len(input) > 0 {
		inputPtr = &input[0]
	}
	var outputPtr *byte
	if len(output) > 0 {
		outputPtr = &output[0]
	}
	var bytesReturned uint32
	if err := windows.DeviceIoControl(handle, controlCode, inputPtr, uint32(len(input)), outputPtr, uint32(len(output)), &bytesReturned, nil); err != nil {
		if errors.Is(err, windows.ERROR_INVALID_FUNCTION) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
			return newResultError(ResultCodeDriverNotReady, "split-tunnel driver protocol is not implemented in this build")
		}
		return newResultError(ResultCodeInternal, err.Error())
	}
	return nil
}

func proxyPID(proxy ProxyInfo) uint32 {
	if proxy == nil {
		return 0
	}
	return proxy.PID()
}

func proxyPort(proxy ProxyInfo) uint16 {
	if proxy == nil {
		return 0
	}
	return proxy.Port()
}

func proxyActiveConnections(proxy ProxyInfo) uint32 {
	if proxy == nil {
		return 0
	}
	return proxy.ActiveConnections()
}

func proxyTxBytes(proxy ProxyInfo) uint64 {
	if proxy == nil {
		return 0
	}
	return proxy.BytesClientToTarget()
}

func proxyRxBytes(proxy ProxyInfo) uint64 {
	if proxy == nil {
		return 0
	}
	return proxy.BytesTargetToClient()
}
