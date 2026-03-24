/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"encoding/gob"
	"errors"
	"fmt"
	"io"
)

type PolicyStore interface {
	Health() HealthResponse
	ApplyPolicy(*ApplyPolicyRequest) ApplyPolicyResponse
	RemovePolicy(*RemovePolicyRequest) RemovePolicyResponse
	QueryPolicy(*QueryPolicyRequest) QueryPolicyResponse
	QueryStats(*QueryStatsRequest) QueryStatsResponse
}

type Server struct {
	store PolicyStore
}

func NewServer(store PolicyStore) *Server {
	return &Server{store: store}
}

func (s *Server) ServeConn(conn io.ReadWriter) error {
	dec := gob.NewDecoder(conn)
	enc := gob.NewEncoder(conn)
	for {
		var messageType MessageType
		if err := dec.Decode(&messageType); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		switch messageType {
		case MessageTypeHealthRequest:
			response := s.store.Health()
			if response.Version == 0 {
				response.Version = ProtocolVersion
			}
			if err := enc.Encode(response); err != nil {
				return err
			}
		case MessageTypeApplyPolicyRequest:
			var request ApplyPolicyRequest
			if err := dec.Decode(&request); err != nil {
				return err
			}
			if err := enc.Encode(s.store.ApplyPolicy(&request)); err != nil {
				return err
			}
		case MessageTypeRemovePolicyRequest:
			var request RemovePolicyRequest
			if err := dec.Decode(&request); err != nil {
				return err
			}
			if err := enc.Encode(s.store.RemovePolicy(&request)); err != nil {
				return err
			}
		case MessageTypeQueryPolicyRequest:
			var request QueryPolicyRequest
			if err := dec.Decode(&request); err != nil {
				return err
			}
			if err := enc.Encode(s.store.QueryPolicy(&request)); err != nil {
				return err
			}
		case MessageTypeQueryStatsRequest:
			var request QueryStatsRequest
			if err := dec.Decode(&request); err != nil {
				return err
			}
			if err := enc.Encode(s.store.QueryStats(&request)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown split-tunnel message type %d", messageType)
		}
	}
}
