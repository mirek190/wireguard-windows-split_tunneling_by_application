/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"encoding/gob"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

type Client struct {
	closer io.Closer
	enc    *gob.Encoder
	dec    *gob.Decoder
}

func Dial() (*Client, error) {
	return DialPath(PipePath)
}

func DialPath(path string) (*Client, error) {
	var lastErr error
	deadline := time.Now().Add(5 * time.Second)
	for {
		file, err := os.OpenFile(path, os.O_RDWR, 0)
		if err == nil {
			return NewClient(file), nil
		}
		lastErr = err
		if time.Now().After(deadline) || !isRetryablePipeError(err) {
			return nil, err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, lastErr
}

func NewClient(conn io.ReadWriteCloser) *Client {
	return &Client{
		closer: conn,
		enc:    gob.NewEncoder(conn),
		dec:    gob.NewDecoder(conn),
	}
}

func isRetryablePipeError(err error) bool {
	return windows.ERROR_FILE_NOT_FOUND == err ||
		windows.ERROR_PATH_NOT_FOUND == err ||
		windows.ERROR_PIPE_BUSY == err
}

func (c *Client) Close() error {
	if c == nil || c.closer == nil {
		return nil
	}
	err := c.closer.Close()
	c.closer = nil
	return err
}

func (c *Client) Health() (*HealthResponse, error) {
	if err := c.enc.Encode(MessageTypeHealthRequest); err != nil {
		return nil, err
	}
	var response HealthResponse
	if err := c.dec.Decode(&response); err != nil {
		return nil, err
	}
	if response.Version != 0 && response.Version != ProtocolVersion {
		return nil, fmt.Errorf("split-tunnel protocol version mismatch: got %d, want %d", response.Version, ProtocolVersion)
	}
	if response.ResultCode != ResultCodeOK {
		if response.Message == "" {
			response.Message = "split-tunnel service health check failed"
		}
		return &response, fmt.Errorf("%s", response.Message)
	}
	return &response, nil
}

func (c *Client) ApplyPolicy(request *ApplyPolicyRequest) (*ApplyPolicyResponse, error) {
	if err := c.enc.Encode(MessageTypeApplyPolicyRequest); err != nil {
		return nil, err
	}
	if err := c.enc.Encode(request); err != nil {
		return nil, err
	}
	var response ApplyPolicyResponse
	if err := c.dec.Decode(&response); err != nil {
		return nil, err
	}
	if response.ResultCode != ResultCodeOK {
		if response.Message == "" {
			response.Message = "split-tunnel service rejected policy"
		}
		return &response, fmt.Errorf("%s", response.Message)
	}
	return &response, nil
}

func (c *Client) RemovePolicy(tunnelName string) (*RemovePolicyResponse, error) {
	if err := c.enc.Encode(MessageTypeRemovePolicyRequest); err != nil {
		return nil, err
	}
	if err := c.enc.Encode(&RemovePolicyRequest{
		Version:    ProtocolVersion,
		TunnelName: tunnelName,
	}); err != nil {
		return nil, err
	}
	var response RemovePolicyResponse
	if err := c.dec.Decode(&response); err != nil {
		return nil, err
	}
	if response.ResultCode != ResultCodeOK {
		if response.Message == "" {
			response.Message = "split-tunnel service failed to remove policy"
		}
		return &response, fmt.Errorf("%s", response.Message)
	}
	return &response, nil
}

func (c *Client) QueryPolicy(tunnelName string) (*QueryPolicyResponse, error) {
	if err := c.enc.Encode(MessageTypeQueryPolicyRequest); err != nil {
		return nil, err
	}
	if err := c.enc.Encode(&QueryPolicyRequest{
		Version:    ProtocolVersion,
		TunnelName: tunnelName,
	}); err != nil {
		return nil, err
	}
	var response QueryPolicyResponse
	if err := c.dec.Decode(&response); err != nil {
		return nil, err
	}
	if response.ResultCode != ResultCodeOK {
		if response.Message == "" {
			response.Message = "split-tunnel service query failed"
		}
		return &response, fmt.Errorf("%s", response.Message)
	}
	return &response, nil
}

func (c *Client) QueryStats(tunnelName string) (*QueryStatsResponse, error) {
	if err := c.enc.Encode(MessageTypeQueryStatsRequest); err != nil {
		return nil, err
	}
	if err := c.enc.Encode(&QueryStatsRequest{
		Version:    ProtocolVersion,
		TunnelName: tunnelName,
	}); err != nil {
		return nil, err
	}
	var response QueryStatsResponse
	if err := c.dec.Decode(&response); err != nil {
		return nil, err
	}
	if response.ResultCode != ResultCodeOK {
		if response.Message == "" {
			response.Message = "split-tunnel service stats query failed"
		}
		return &response, fmt.Errorf("%s", response.Message)
	}
	return &response, nil
}
