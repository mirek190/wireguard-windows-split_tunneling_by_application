/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"io"
	"net"
	"os"
	"sync/atomic"

	"golang.org/x/sys/windows"
)

type pipeListener struct {
	path   string
	closed uint32
}

func Listen(path string) listener {
	return &pipeListener{path: path}
}

func (l *pipeListener) Close() error {
	if !atomic.CompareAndSwapUint32(&l.closed, 0, 1) {
		return nil
	}
	pipe, err := os.OpenFile(l.path, os.O_RDWR, 0)
	if err == nil {
		pipe.Close()
	}
	return nil
}

func (l *pipeListener) Accept() (io.ReadWriteCloser, error) {
	if atomic.LoadUint32(&l.closed) != 0 {
		return nil, net.ErrClosed
	}
	path16, err := windows.UTF16PtrFromString(l.path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateNamedPipe(
		path16,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		windows.PIPE_UNLIMITED_INSTANCES,
		64*1024,
		64*1024,
		0,
		nil,
	)
	if err != nil {
		return nil, err
	}
	err = windows.ConnectNamedPipe(handle, nil)
	if err != nil && err != windows.ERROR_PIPE_CONNECTED {
		windows.CloseHandle(handle)
		if atomic.LoadUint32(&l.closed) != 0 {
			return nil, net.ErrClosed
		}
		return nil, err
	}
	if atomic.LoadUint32(&l.closed) != 0 {
		windows.CloseHandle(handle)
		return nil, net.ErrClosed
	}
	return os.NewFile(uintptr(handle), l.path), nil
}
