/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

#pragma once

#include <ntddk.h>

#ifndef NDIS_WDM
#define NDIS_WDM 1
#endif

#ifndef NDIS630
#define NDIS630 1
#endif

#include <ndis.h>
#include <fwpmk.h>
#include <fwpsk.h>

#include "ioctl.h"

#define WGSPLIT_DEVICE_NAME L"\\Device\\WireGuardSplitTunnelDriver"
#define WGSPLIT_DOS_DEVICE_NAME L"\\DosDevices\\WireGuardSplitTunnelDriver"

typedef struct _WGSPLIT_POLICY_ENTRY
{
    LIST_ENTRY ListEntry;
    ULONGLONG Generation;
    ULONG Flags;
    ULONGLONG InterfaceLuid;
    ULONG ProxyPid;
    USHORT ProxyPort;
    volatile LONG64 MatchCount;
    volatile LONG64 BlockCount;
    UNICODE_STRING TunnelName;
    PVOID PolicyBlob;
    ULONG PolicyBlobSize;
} WGSPLIT_POLICY_ENTRY, *PWGSPLIT_POLICY_ENTRY;

typedef struct _WGSPLIT_DEVICE_EXTENSION
{
    EX_PUSH_LOCK PolicyLock;
    LIST_ENTRY PolicyList;
    HANDLE EngineHandle;
    HANDLE RedirectHandle;
    UINT32 AuthConnectCalloutIdV4;
    UINT32 AuthConnectCalloutIdV6;
    BOOLEAN WfpReady;
    NTSTATUS WfpStatus;
    ULONG WfpStage;
} WGSPLIT_DEVICE_EXTENSION, *PWGSPLIT_DEVICE_EXTENSION;

typedef struct _WGSPLIT_REDIRECT_CONTEXT_V4
{
    SOCKADDR_IN OriginalRemoteAddress;
    ULONGLONG InterfaceLuid;
    ULONG ProxyPid;
    USHORT ProxyPort;
    USHORT Reserved;
} WGSPLIT_REDIRECT_CONTEXT_V4, *PWGSPLIT_REDIRECT_CONTEXT_V4;

typedef struct _WGSPLIT_REDIRECT_CONTEXT_V6
{
    SOCKADDR_IN6 OriginalRemoteAddress;
    ULONGLONG InterfaceLuid;
    ULONG ProxyPid;
    USHORT ProxyPort;
    USHORT Reserved;
} WGSPLIT_REDIRECT_CONTEXT_V6, *PWGSPLIT_REDIRECT_CONTEXT_V6;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD WgSplitDriverUnload;
DRIVER_DISPATCH WgSplitDispatchCreateClose;
DRIVER_DISPATCH WgSplitDispatchDeviceControl;
