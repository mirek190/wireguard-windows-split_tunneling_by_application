/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import "sync"

type Backend interface {
	Health() HealthResponse
	ApplyPolicy(*ApplyPolicyRequest, uint64) error
	RemovePolicy(string) error
	QueryStats(string) QueryStatsResponse
}

type NoopBackend struct {
	lock        sync.Mutex
	generations map[string]uint64
}

type ProxyInfo interface {
	PID() uint32
	Port() uint16
	ActiveConnections() uint32
	BytesClientToTarget() uint64
	BytesTargetToClient() uint64
}

func NewNoopBackend() *NoopBackend {
	return &NoopBackend{
		generations: make(map[string]uint64),
	}
}

func (b *NoopBackend) Health() HealthResponse {
	return HealthResponse{
		Version:      ProtocolVersion,
		ResultCode:   ResultCodeOK,
		DriverLoaded: false,
		Ready:        true,
		Enforcing:    false,
		Backend:      "noop",
		Message:      "split-tunnel policies are stored only; no enforcement backend is loaded",
	}
}

func (b *NoopBackend) ApplyPolicy(request *ApplyPolicyRequest, generation uint64) error {
	b.lock.Lock()
	defer b.lock.Unlock()
	b.generations[request.TunnelName] = generation
	return nil
}

func (b *NoopBackend) RemovePolicy(tunnelName string) error {
	b.lock.Lock()
	defer b.lock.Unlock()
	delete(b.generations, tunnelName)
	return nil
}

func (b *NoopBackend) QueryStats(tunnelName string) QueryStatsResponse {
	b.lock.Lock()
	defer b.lock.Unlock()
	generation, ok := b.generations[tunnelName]
	return QueryStatsResponse{
		ResultCode:       ResultCodeOK,
		Present:          ok,
		Generation:       generation,
		BackendApplied:   ok,
		BackendEnforcing: false,
	}
}
