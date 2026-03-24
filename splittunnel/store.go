/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"golang.zx2c4.com/wireguard/windows/conf"
)

type persistedPolicy struct {
	Generation uint64             `json:"generation"`
	Request    ApplyPolicyRequest `json:"request"`
}

type FileStore struct {
	lock       sync.Mutex
	path       string
	generation uint64
	policies   map[string]*ApplyPolicyRequest
}

func defaultStorePath() (string, error) {
	root, err := conf.RootDirectory(true)
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "split-tunnel-policies.json"), nil
}

func NewDefaultStore() (*FileStore, error) {
	path, err := defaultStorePath()
	if err != nil {
		return nil, err
	}
	return NewFileStore(path)
}

func NewFileStore(path string) (*FileStore, error) {
	s := &FileStore{
		path:     path,
		policies: make(map[string]*ApplyPolicyRequest),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *FileStore) Health() HealthResponse {
	return HealthResponse{
		Version:      ProtocolVersion,
		ResultCode:   ResultCodeOK,
		DriverLoaded: true,
		Ready:        true,
		Enforcing:    false,
		Backend:      "store",
	}
}

func (s *FileStore) ApplyPolicy(request *ApplyPolicyRequest) ApplyPolicyResponse {
	if request == nil {
		return ApplyPolicyResponse{ResultCode: ResultCodeInternal, Message: "missing policy request"}
	}
	if request.Version != ProtocolVersion {
		return ApplyPolicyResponse{ResultCode: ResultCodeVersionMismatch, Message: "unsupported split-tunnel protocol version"}
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	s.generation++
	cloned := cloneRequest(request)
	s.policies[request.TunnelName] = cloned
	if err := s.saveLocked(); err != nil {
		return ApplyPolicyResponse{ResultCode: ResultCodeInternal, Message: err.Error()}
	}
	return ApplyPolicyResponse{
		ResultCode: ResultCodeOK,
		Generation: s.generation,
	}
}

func (s *FileStore) RemovePolicy(request *RemovePolicyRequest) RemovePolicyResponse {
	if request == nil {
		return RemovePolicyResponse{ResultCode: ResultCodeInternal, Message: "missing remove policy request"}
	}
	if request.Version != ProtocolVersion {
		return RemovePolicyResponse{ResultCode: ResultCodeVersionMismatch, Message: "unsupported split-tunnel protocol version"}
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	delete(s.policies, request.TunnelName)
	if err := s.saveLocked(); err != nil {
		return RemovePolicyResponse{ResultCode: ResultCodeInternal, Message: err.Error()}
	}
	return RemovePolicyResponse{ResultCode: ResultCodeOK}
}

func (s *FileStore) QueryPolicy(request *QueryPolicyRequest) QueryPolicyResponse {
	if request == nil {
		return QueryPolicyResponse{ResultCode: ResultCodeInternal, Message: "missing query policy request"}
	}
	if request.Version != ProtocolVersion {
		return QueryPolicyResponse{ResultCode: ResultCodeVersionMismatch, Message: "unsupported split-tunnel protocol version"}
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	policy, ok := s.policies[request.TunnelName]
	if !ok {
		return QueryPolicyResponse{ResultCode: ResultCodeOK}
	}
	return QueryPolicyResponse{
		ResultCode:   ResultCodeOK,
		Present:      true,
		Generation:   s.generation,
		IncludedApps: append([]string(nil), policy.IncludedApps...),
		EnableIPv4:   policy.EnableIPv4,
		EnableIPv6:   policy.EnableIPv6,
		FailClosed:   policy.FailClosed,
	}
}

func (s *FileStore) QueryStats(request *QueryStatsRequest) QueryStatsResponse {
	if request == nil {
		return QueryStatsResponse{ResultCode: ResultCodeInternal, Message: "missing query stats request"}
	}
	if request.Version != ProtocolVersion {
		return QueryStatsResponse{ResultCode: ResultCodeVersionMismatch, Message: "unsupported split-tunnel protocol version"}
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	if _, ok := s.policies[request.TunnelName]; !ok {
		return QueryStatsResponse{ResultCode: ResultCodeOK}
	}
	return QueryStatsResponse{ResultCode: ResultCodeOK, Present: true, Generation: s.generation}
}

func (s *FileStore) load() error {
	bytes, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var persisted map[string]persistedPolicy
	if err := json.Unmarshal(bytes, &persisted); err != nil {
		return err
	}
	for tunnelName, policy := range persisted {
		req := cloneRequest(&policy.Request)
		s.policies[tunnelName] = req
		if policy.Generation > s.generation {
			s.generation = policy.Generation
		}
	}
	return nil
}

func (s *FileStore) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	persisted := make(map[string]persistedPolicy, len(s.policies))
	for tunnelName, policy := range s.policies {
		persisted[tunnelName] = persistedPolicy{
			Generation: s.generation,
			Request:    *cloneRequest(policy),
		}
	}
	bytes, err := json.MarshalIndent(persisted, "", "\t")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, bytes, 0o600)
}

func cloneRequest(request *ApplyPolicyRequest) *ApplyPolicyRequest {
	if request == nil {
		return nil
	}
	cloned := *request
	cloned.VPNDNS = append([]netip.Addr(nil), request.VPNDNS...)
	cloned.IncludedApps = append([]string(nil), request.IncludedApps...)
	return &cloned
}

func (s *FileStore) Snapshot() (uint64, map[string]*ApplyPolicyRequest) {
	s.lock.Lock()
	defer s.lock.Unlock()
	snapshot := make(map[string]*ApplyPolicyRequest, len(s.policies))
	for tunnelName, policy := range s.policies {
		snapshot[tunnelName] = cloneRequest(policy)
	}
	return s.generation, snapshot
}
