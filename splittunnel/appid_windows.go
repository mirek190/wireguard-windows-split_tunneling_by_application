/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splittunnel

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type fwpByteBlob struct {
	size uint32
	data *byte
}

var (
	modFwpuclnt                  = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmGetAppIdFromFileName = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory           = modFwpuclnt.NewProc("FwpmFreeMemory0")
)

func resolveAppID(path string) ([]byte, error) {
	path16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *fwpByteBlob
	r1, _, e1 := syscall.Syscall(procFwpmGetAppIdFromFileName.Addr(), 2, uintptr(unsafe.Pointer(path16)), uintptr(unsafe.Pointer(&blob)), 0)
	if r1 != 0 {
		if e1 != 0 {
			return nil, error(e1)
		}
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0 failed with %#x", r1)
	}
	if blob == nil || blob.data == nil || blob.size == 0 {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0 returned an empty blob")
	}
	defer fwpmFreeMemory(unsafe.Pointer(&blob))

	return append([]byte(nil), unsafe.Slice(blob.data, blob.size)...), nil
}

func fwpmFreeMemory(p unsafe.Pointer) {
	syscall.Syscall(procFwpmFreeMemory.Addr(), 1, uintptr(p), 0, 0)
}
