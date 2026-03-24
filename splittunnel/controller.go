/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

type Controller struct {
	store   *FileStore
	backend Backend
}

func NewController(store *FileStore, backend Backend) *Controller {
	return &Controller{store: store, backend: backend}
}

func NewDefaultController(proxy ProxyInfo) (*Controller, error) {
	store, err := NewDefaultStore()
	if err != nil {
		return nil, err
	}
	controller := NewController(store, NewDefaultBackend(proxy))
	if err := controller.Restore(); err != nil {
		return nil, err
	}
	return controller, nil
}

func (c *Controller) Health() HealthResponse {
	if c.backend == nil {
		return HealthResponse{
			Version:    ProtocolVersion,
			ResultCode: ResultCodeInternal,
			Message:    "split-tunnel backend unavailable",
		}
	}
	return c.backend.Health()
}

func (c *Controller) ApplyPolicy(request *ApplyPolicyRequest) ApplyPolicyResponse {
	response := c.store.ApplyPolicy(request)
	if response.ResultCode != ResultCodeOK {
		return response
	}
	if err := c.backend.ApplyPolicy(request, response.Generation); err != nil {
		_ = c.store.RemovePolicy(&RemovePolicyRequest{Version: ProtocolVersion, TunnelName: request.TunnelName})
		return ApplyPolicyResponse{
			ResultCode: resultCodeFromError(err, ResultCodeInternal),
			Message:    err.Error(),
		}
	}
	return response
}

func (c *Controller) RemovePolicy(request *RemovePolicyRequest) RemovePolicyResponse {
	if err := c.backend.RemovePolicy(request.TunnelName); err != nil {
		return RemovePolicyResponse{
			ResultCode: resultCodeFromError(err, ResultCodeInternal),
			Message:    err.Error(),
		}
	}
	return c.store.RemovePolicy(request)
}

func (c *Controller) QueryPolicy(request *QueryPolicyRequest) QueryPolicyResponse {
	response := c.store.QueryPolicy(request)
	if response.ResultCode != ResultCodeOK || !response.Present || c.backend == nil {
		return response
	}
	stats := c.backend.QueryStats(request.TunnelName)
	if stats.ResultCode != ResultCodeOK {
		response.Message = stats.Message
		return response
	}
	response.BackendApplied = stats.BackendApplied
	response.BackendEnforcing = stats.BackendEnforcing
	return response
}

func (c *Controller) QueryStats(request *QueryStatsRequest) QueryStatsResponse {
	if request == nil {
		return QueryStatsResponse{ResultCode: ResultCodeInternal, Message: "missing query stats request"}
	}
	if request.Version != ProtocolVersion {
		return QueryStatsResponse{ResultCode: ResultCodeVersionMismatch, Message: "unsupported split-tunnel protocol version"}
	}
	if c.backend == nil {
		return QueryStatsResponse{ResultCode: ResultCodeInternal, Message: "split-tunnel backend unavailable"}
	}
	stats := c.backend.QueryStats(request.TunnelName)
	if stats.ResultCode != ResultCodeOK {
		return stats
	}
	storeQuery := c.store.QueryPolicy(&QueryPolicyRequest{
		Version:    request.Version,
		TunnelName: request.TunnelName,
	})
	if storeQuery.ResultCode != ResultCodeOK {
		return QueryStatsResponse{ResultCode: storeQuery.ResultCode, Message: storeQuery.Message}
	}
	stats.Present = storeQuery.Present
	if stats.Generation == 0 {
		stats.Generation = storeQuery.Generation
	}
	return stats
}

func (c *Controller) Restore() error {
	generation, policies := c.store.Snapshot()
	for _, policy := range policies {
		if err := c.backend.ApplyPolicy(policy, generation); err != nil {
			continue
		}
	}
	return nil
}
