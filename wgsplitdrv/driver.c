/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

#include <initguid.h>

#include "driver.h"

DEFINE_GUID(WgSplitProviderGuid, 0x86f70f67, 0xdb59, 0x4df4, 0x8d, 0x31, 0x14, 0x5e, 0xca, 0x6f, 0x55, 0x90);
DEFINE_GUID(WgSplitSublayerGuid, 0xf5b12057, 0x49cf, 0x4d17, 0xaa, 0xb0, 0xaf, 0xc0, 0x8f, 0xe8, 0x2f, 0x29);
DEFINE_GUID(WgSplitCalloutAuthConnectV4Guid, 0x76895d7a, 0xba93, 0x40d7, 0xb0, 0x6c, 0x7d, 0x8e, 0xf1, 0xf8, 0x96, 0xa1);
DEFINE_GUID(WgSplitCalloutAuthConnectV6Guid, 0x114561a9, 0x7868, 0x4bd8, 0x85, 0x8d, 0xf0, 0x31, 0x3d, 0x39, 0x0d, 0xb9);
DEFINE_GUID(WgSplitFilterAuthConnectV4Guid, 0x0f1ab73a, 0x7b4b, 0x4f9a, 0x80, 0x68, 0xab, 0x51, 0xcf, 0x9b, 0xa5, 0x0a);
DEFINE_GUID(WgSplitFilterAuthConnectV6Guid, 0x089c10c0, 0x3a2d, 0x4cf8, 0x8e, 0x24, 0x15, 0x61, 0x14, 0x5c, 0x02, 0x59);

static void NTAPI WgSplitClassifyAuthConnectV4(const FWPS_INCOMING_VALUES0 *FixedValues,
                                               const FWPS_INCOMING_METADATA_VALUES0 *MetaValues,
                                               void *LayerData,
                                               const void *ClassifyContext,
                                               const FWPS_FILTER1 *Filter,
                                               UINT64 FlowContext,
                                               FWPS_CLASSIFY_OUT0 *ClassifyOut);
static void NTAPI WgSplitClassifyAuthConnectV6(const FWPS_INCOMING_VALUES0 *FixedValues,
                                               const FWPS_INCOMING_METADATA_VALUES0 *MetaValues,
                                               void *LayerData,
                                               const void *ClassifyContext,
                                               const FWPS_FILTER1 *Filter,
                                               UINT64 FlowContext,
                                               FWPS_CLASSIFY_OUT0 *ClassifyOut);
static NTSTATUS NTAPI WgSplitCalloutNotify(FWPS_CALLOUT_NOTIFY_TYPE NotifyType,
                                           const GUID *FilterKey,
                                           FWPS_FILTER1 *Filter);
static NTSTATUS WgSplitRegisterWfp(_In_ PDEVICE_OBJECT DeviceObject);
static VOID WgSplitUnregisterWfp(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension);
static PWGSPLIT_POLICY_ENTRY WgSplitFindMatchingPolicyForApp(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _In_reads_bytes_opt_(AppId->size) const FWP_BYTE_BLOB *AppId);
static NTSTATUS WgSplitApplyRedirectV4(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _In_ PWGSPLIT_POLICY_ENTRY PolicyEntry, _In_ const void *ClassifyContext, _Inout_ FWPS_CLASSIFY_OUT0 *ClassifyOut);
static NTSTATUS WgSplitApplyRedirectV6(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _In_ PWGSPLIT_POLICY_ENTRY PolicyEntry, _In_ const void *ClassifyContext, _Inout_ FWPS_CLASSIFY_OUT0 *ClassifyOut);
static BOOLEAN WgSplitIsProxyDestinationV4(_In_ const FWPS_INCOMING_VALUES0 *FixedValues, _In_opt_ const void *LayerData, _In_ PWGSPLIT_POLICY_ENTRY PolicyEntry);
static BOOLEAN WgSplitIsProxyDestinationV6(_In_ const FWPS_INCOMING_VALUES0 *FixedValues, _In_opt_ const void *LayerData, _In_ PWGSPLIT_POLICY_ENTRY PolicyEntry);
static BOOLEAN WgSplitPolicyMatchesAppIdLocked(_In_ PWGSPLIT_POLICY_ENTRY PolicyEntry, _In_reads_bytes_opt_(AppId->size) const FWP_BYTE_BLOB *AppId);
static NTSTATUS WgSplitHandleGetVersion(_Inout_ PIRP Irp, _In_ PIO_STACK_LOCATION StackLocation);
static NTSTATUS WgSplitHandleApplyPolicy(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _Inout_ PIRP Irp, _In_ PIO_STACK_LOCATION StackLocation);
static NTSTATUS WgSplitHandleRemovePolicy(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _Inout_ PIRP Irp, _In_ PIO_STACK_LOCATION StackLocation);
static NTSTATUS WgSplitHandleQueryStats(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _Inout_ PIRP Irp, _In_ PIO_STACK_LOCATION StackLocation);
static VOID WgSplitFreePolicyEntry(_In_ PWGSPLIT_POLICY_ENTRY Entry);
static PWGSPLIT_POLICY_ENTRY WgSplitFindPolicyLocked(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _In_ PCUNICODE_STRING TunnelName);
static NTSTATUS WgSplitValidatePolicyBuffer(_In_reads_bytes_(InputLength) const UCHAR *InputBuffer, _In_ ULONG InputLength, _Out_ const WGSPLIT_DRIVER_POLICY_HEADER **Header, _Out_ UNICODE_STRING *TunnelName);
static NTSTATUS WgSplitValidateTunnelRequest(_In_reads_bytes_(InputLength) const UCHAR *InputBuffer, _In_ ULONG InputLength, _Out_ UNICODE_STRING *TunnelName);
static NTSTATUS WgSplitValidateUnicodeField(_In_reads_bytes_(BufferLength) const UCHAR *Buffer, _In_ ULONG BufferLength, _In_ ULONG Offset, _In_ ULONG Size, _Out_ UNICODE_STRING *StringValue);
static BOOLEAN WgSplitRangeIsWithin(_In_ ULONG TotalLength, _In_ ULONG Offset, _In_ ULONG Size);

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING deviceName;
    UNICODE_STRING symbolicLinkName;
    PDEVICE_OBJECT deviceObject = NULL;
    PWGSPLIT_DEVICE_EXTENSION deviceExtension;
    ULONG index;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlInitUnicodeString(&deviceName, WGSPLIT_DEVICE_NAME);
    status = IoCreateDevice(DriverObject,
                            sizeof(WGSPLIT_DEVICE_EXTENSION),
                            &deviceName,
                            FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN,
                            FALSE,
                            &deviceObject);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    deviceExtension = (PWGSPLIT_DEVICE_EXTENSION)deviceObject->DeviceExtension;
    ExInitializePushLock(&deviceExtension->PolicyLock);
    InitializeListHead(&deviceExtension->PolicyList);
    deviceExtension->EngineHandle = NULL;
    deviceExtension->RedirectHandle = NULL;
    deviceExtension->AuthConnectCalloutIdV4 = 0;
    deviceExtension->AuthConnectCalloutIdV6 = 0;
    deviceExtension->WfpReady = FALSE;
    deviceExtension->WfpStatus = STATUS_UNSUCCESSFUL;
    deviceExtension->WfpStage = 0;

    for (index = 0; index <= IRP_MJ_MAXIMUM_FUNCTION; ++index)
    {
        DriverObject->MajorFunction[index] = WgSplitDispatchCreateClose;
    }
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = WgSplitDispatchDeviceControl;
    DriverObject->DriverUnload = WgSplitDriverUnload;

    deviceObject->Flags |= DO_BUFFERED_IO;
    deviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    RtlInitUnicodeString(&symbolicLinkName, WGSPLIT_DOS_DEVICE_NAME);
    status = IoCreateSymbolicLink(&symbolicLinkName, &deviceName);
    if (!NT_SUCCESS(status))
    {
        IoDeleteDevice(deviceObject);
        return status;
    }

    status = FwpsRedirectHandleCreate0(&WgSplitProviderGuid, 0, &deviceExtension->RedirectHandle);
    if (!NT_SUCCESS(status))
    {
        IoDeleteSymbolicLink(&symbolicLinkName);
        IoDeleteDevice(deviceObject);
        return status;
    }

    status = WgSplitRegisterWfp(deviceObject);
    deviceExtension->WfpStatus = status;
    if (NT_SUCCESS(status))
    {
        deviceExtension->WfpReady = TRUE;
    }

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID WgSplitDriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symbolicLinkName;
    PDEVICE_OBJECT deviceObject = DriverObject->DeviceObject;
    PWGSPLIT_DEVICE_EXTENSION deviceExtension;

    RtlInitUnicodeString(&symbolicLinkName, WGSPLIT_DOS_DEVICE_NAME);
    IoDeleteSymbolicLink(&symbolicLinkName);

    if (deviceObject == NULL)
    {
        return;
    }

    deviceExtension = (PWGSPLIT_DEVICE_EXTENSION)deviceObject->DeviceExtension;
    WgSplitUnregisterWfp(deviceExtension);
    if (deviceExtension->RedirectHandle != NULL)
    {
        FwpsRedirectHandleDestroy0(deviceExtension->RedirectHandle);
        deviceExtension->RedirectHandle = NULL;
    }
    ExAcquirePushLockExclusive(&deviceExtension->PolicyLock);
    while (!IsListEmpty(&deviceExtension->PolicyList))
    {
        PLIST_ENTRY listEntry = RemoveHeadList(&deviceExtension->PolicyList);
        WgSplitFreePolicyEntry(CONTAINING_RECORD(listEntry, WGSPLIT_POLICY_ENTRY, ListEntry));
    }
    ExReleasePushLockExclusive(&deviceExtension->PolicyLock);

    IoDeleteDevice(deviceObject);
}

static VOID NTAPI WgSplitClassifyAuthConnectV4(const FWPS_INCOMING_VALUES0 *FixedValues,
                                               const FWPS_INCOMING_METADATA_VALUES0 *MetaValues,
                                               void *LayerData,
                                               const void *ClassifyContext,
                                               const FWPS_FILTER1 *Filter,
                                               UINT64 FlowContext,
                                               FWPS_CLASSIFY_OUT0 *ClassifyOut)
{
    const FWP_BYTE_BLOB *appId = NULL;
    PWGSPLIT_DEVICE_EXTENSION deviceExtension;
    PWGSPLIT_POLICY_ENTRY policyEntry;
    UINT8 protocol = 0;

    UNREFERENCED_PARAMETER(MetaValues);
    UNREFERENCED_PARAMETER(LayerData);
    UNREFERENCED_PARAMETER(FlowContext);

    if ((ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0 || Filter == NULL || Filter->context == 0 || ClassifyContext == NULL)
    {
        return;
    }

    deviceExtension = (PWGSPLIT_DEVICE_EXTENSION)(ULONG_PTR)Filter->context;
    if (FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_ALE_APP_ID].value.type == FWP_BYTE_BLOB_TYPE)
    {
        appId = FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_ALE_APP_ID].value.byteBlob;
    }
    if (FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_PROTOCOL].value.type == FWP_UINT8)
    {
        protocol = FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_PROTOCOL].value.uint8;
    }

    policyEntry = WgSplitFindMatchingPolicyForApp(deviceExtension, appId);
    if (policyEntry != NULL)
    {
        if (WgSplitIsProxyDestinationV4(FixedValues, LayerData, policyEntry))
        {
            ClassifyOut->actionType = FWP_ACTION_PERMIT;
            ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
            return;
        }
        if (protocol != IPPROTO_TCP)
        {
            InterlockedIncrement64(&policyEntry->BlockCount);
            ClassifyOut->actionType = FWP_ACTION_BLOCK;
            ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
            return;
        }
        if (!NT_SUCCESS(WgSplitApplyRedirectV4(deviceExtension, policyEntry, ClassifyContext, ClassifyOut)))
        {
            InterlockedIncrement64(&policyEntry->BlockCount);
            ClassifyOut->actionType = FWP_ACTION_BLOCK;
            ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
    }
}

static VOID NTAPI WgSplitClassifyAuthConnectV6(const FWPS_INCOMING_VALUES0 *FixedValues,
                                               const FWPS_INCOMING_METADATA_VALUES0 *MetaValues,
                                               void *LayerData,
                                               const void *ClassifyContext,
                                               const FWPS_FILTER1 *Filter,
                                               UINT64 FlowContext,
                                               FWPS_CLASSIFY_OUT0 *ClassifyOut)
{
    const FWP_BYTE_BLOB *appId = NULL;
    PWGSPLIT_DEVICE_EXTENSION deviceExtension;
    PWGSPLIT_POLICY_ENTRY policyEntry;
    UINT8 protocol = 0;

    UNREFERENCED_PARAMETER(MetaValues);
    UNREFERENCED_PARAMETER(LayerData);
    UNREFERENCED_PARAMETER(FlowContext);

    if ((ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0 || Filter == NULL || Filter->context == 0 || ClassifyContext == NULL)
    {
        return;
    }

    deviceExtension = (PWGSPLIT_DEVICE_EXTENSION)(ULONG_PTR)Filter->context;
    if (FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_ALE_APP_ID].value.type == FWP_BYTE_BLOB_TYPE)
    {
        appId = FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_ALE_APP_ID].value.byteBlob;
    }
    if (FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_PROTOCOL].value.type == FWP_UINT8)
    {
        protocol = FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_PROTOCOL].value.uint8;
    }

    policyEntry = WgSplitFindMatchingPolicyForApp(deviceExtension, appId);
    if (policyEntry != NULL)
    {
        if (WgSplitIsProxyDestinationV6(FixedValues, LayerData, policyEntry))
        {
            ClassifyOut->actionType = FWP_ACTION_PERMIT;
            ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
            return;
        }
        if (protocol != IPPROTO_TCP)
        {
            InterlockedIncrement64(&policyEntry->BlockCount);
            ClassifyOut->actionType = FWP_ACTION_BLOCK;
            ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
            return;
        }
        if (!NT_SUCCESS(WgSplitApplyRedirectV6(deviceExtension, policyEntry, ClassifyContext, ClassifyOut)))
        {
            InterlockedIncrement64(&policyEntry->BlockCount);
            ClassifyOut->actionType = FWP_ACTION_BLOCK;
            ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
    }
}

static NTSTATUS NTAPI WgSplitCalloutNotify(FWPS_CALLOUT_NOTIFY_TYPE NotifyType,
                                           const GUID *FilterKey,
                                           FWPS_FILTER1 *Filter)
{
    UNREFERENCED_PARAMETER(NotifyType);
    UNREFERENCED_PARAMETER(FilterKey);
    UNREFERENCED_PARAMETER(Filter);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS WgSplitDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS WgSplitDispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stackLocation = IoGetCurrentIrpStackLocation(Irp);
    PWGSPLIT_DEVICE_EXTENSION deviceExtension = (PWGSPLIT_DEVICE_EXTENSION)DeviceObject->DeviceExtension;
    NTSTATUS status;

    switch (stackLocation->Parameters.DeviceIoControl.IoControlCode)
    {
    case WGSPLIT_IOCTL_GET_VERSION:
        status = WgSplitHandleGetVersion(Irp, stackLocation);
        break;
    case WGSPLIT_IOCTL_APPLY_POLICY:
        status = WgSplitHandleApplyPolicy(deviceExtension, Irp, stackLocation);
        break;
    case WGSPLIT_IOCTL_REMOVE_POLICY:
        status = WgSplitHandleRemovePolicy(deviceExtension, Irp, stackLocation);
        break;
    case WGSPLIT_IOCTL_QUERY_STATS:
        status = WgSplitHandleQueryStats(deviceExtension, Irp, stackLocation);
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        break;
    }

    Irp->IoStatus.Status = status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

_Use_decl_annotations_
static NTSTATUS WgSplitHandleGetVersion(PIRP Irp, PIO_STACK_LOCATION StackLocation)
{
    PWGSPLIT_DRIVER_VERSION_RESPONSE output;

    if (StackLocation->Parameters.DeviceIoControl.OutputBufferLength < sizeof(*output) || Irp->AssociatedIrp.SystemBuffer == NULL)
    {
        Irp->IoStatus.Information = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }

    output = (PWGSPLIT_DRIVER_VERSION_RESPONSE)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(output, sizeof(*output));
    output->Version = WGSPLIT_POLICY_VERSION;
    output->Flags = WGSPLIT_VERSION_FLAG_POLICY_STORE | WGSPLIT_VERSION_FLAG_STATS;
    output->WfpStatus = STATUS_SUCCESS;
    output->WfpStage = 0;
    if (StackLocation->DeviceObject != NULL)
    {
        PWGSPLIT_DEVICE_EXTENSION deviceExtension = (PWGSPLIT_DEVICE_EXTENSION)StackLocation->DeviceObject->DeviceExtension;
        if (deviceExtension != NULL && deviceExtension->WfpReady && deviceExtension->RedirectHandle != NULL)
        {
            output->Flags |= WGSPLIT_VERSION_FLAG_ENFORCING;
        }
        if (deviceExtension != NULL)
        {
            output->WfpStatus = deviceExtension->WfpStatus;
            output->WfpStage = deviceExtension->WfpStage;
        }
    }
    Irp->IoStatus.Information = sizeof(*output);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS WgSplitHandleApplyPolicy(PWGSPLIT_DEVICE_EXTENSION DeviceExtension, PIRP Irp, PIO_STACK_LOCATION StackLocation)
{
    const UCHAR *inputBuffer = (const UCHAR *)Irp->AssociatedIrp.SystemBuffer;
    const WGSPLIT_DRIVER_POLICY_HEADER *header;
    UNICODE_STRING tunnelName;
    PWGSPLIT_POLICY_ENTRY policyEntry;
    PWGSPLIT_POLICY_ENTRY existingEntry;
    NTSTATUS status;

    if (inputBuffer == NULL)
    {
        Irp->IoStatus.Information = 0;
        return STATUS_INVALID_PARAMETER;
    }

    status = WgSplitValidatePolicyBuffer(inputBuffer, StackLocation->Parameters.DeviceIoControl.InputBufferLength, &header, &tunnelName);
    if (!NT_SUCCESS(status))
    {
        Irp->IoStatus.Information = 0;
        return status;
    }

    policyEntry = (PWGSPLIT_POLICY_ENTRY)ExAllocatePoolZero(NonPagedPoolNx, sizeof(*policyEntry), WGSPLITDRV_TAG);
    if (policyEntry == NULL)
    {
        Irp->IoStatus.Information = 0;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    policyEntry->PolicyBlob = ExAllocatePoolZero(NonPagedPoolNx, header->TotalSize, WGSPLITDRV_TAG);
    if (policyEntry->PolicyBlob == NULL)
    {
        ExFreePoolWithTag(policyEntry, WGSPLITDRV_TAG);
        Irp->IoStatus.Information = 0;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    policyEntry->TunnelName.Buffer = (PWSTR)ExAllocatePoolZero(NonPagedPoolNx, tunnelName.Length + sizeof(WCHAR), WGSPLITDRV_TAG);
    if (policyEntry->TunnelName.Buffer == NULL)
    {
        WgSplitFreePolicyEntry(policyEntry);
        Irp->IoStatus.Information = 0;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(policyEntry->PolicyBlob, inputBuffer, header->TotalSize);
    RtlCopyMemory(policyEntry->TunnelName.Buffer, tunnelName.Buffer, tunnelName.Length);

    policyEntry->PolicyBlobSize = header->TotalSize;
    policyEntry->Generation = header->Generation;
    policyEntry->Flags = header->Flags;
    policyEntry->InterfaceLuid = header->InterfaceLuid;
    policyEntry->ProxyPid = header->ProxyPid;
    policyEntry->ProxyPort = header->ProxyPort;
    policyEntry->TunnelName.Length = tunnelName.Length;
    policyEntry->TunnelName.MaximumLength = tunnelName.Length + sizeof(WCHAR);

    ExAcquirePushLockExclusive(&DeviceExtension->PolicyLock);
    existingEntry = WgSplitFindPolicyLocked(DeviceExtension, &policyEntry->TunnelName);
    if (existingEntry != NULL)
    {
        RemoveEntryList(&existingEntry->ListEntry);
        WgSplitFreePolicyEntry(existingEntry);
    }
    InsertTailList(&DeviceExtension->PolicyList, &policyEntry->ListEntry);
    ExReleasePushLockExclusive(&DeviceExtension->PolicyLock);

    Irp->IoStatus.Information = 0;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS WgSplitHandleRemovePolicy(PWGSPLIT_DEVICE_EXTENSION DeviceExtension, PIRP Irp, PIO_STACK_LOCATION StackLocation)
{
    const UCHAR *inputBuffer = (const UCHAR *)Irp->AssociatedIrp.SystemBuffer;
    UNICODE_STRING tunnelName;
    PWGSPLIT_POLICY_ENTRY existingEntry;
    NTSTATUS status;

    if (inputBuffer == NULL)
    {
        Irp->IoStatus.Information = 0;
        return STATUS_INVALID_PARAMETER;
    }

    status = WgSplitValidateTunnelRequest(inputBuffer, StackLocation->Parameters.DeviceIoControl.InputBufferLength, &tunnelName);
    if (!NT_SUCCESS(status))
    {
        Irp->IoStatus.Information = 0;
        return status;
    }

    ExAcquirePushLockExclusive(&DeviceExtension->PolicyLock);
    existingEntry = WgSplitFindPolicyLocked(DeviceExtension, &tunnelName);
    if (existingEntry != NULL)
    {
        RemoveEntryList(&existingEntry->ListEntry);
    }
    ExReleasePushLockExclusive(&DeviceExtension->PolicyLock);

    if (existingEntry != NULL)
    {
        WgSplitFreePolicyEntry(existingEntry);
    }

    Irp->IoStatus.Information = 0;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS WgSplitHandleQueryStats(PWGSPLIT_DEVICE_EXTENSION DeviceExtension, PIRP Irp, PIO_STACK_LOCATION StackLocation)
{
    const UCHAR *inputBuffer = (const UCHAR *)Irp->AssociatedIrp.SystemBuffer;
    UNICODE_STRING tunnelName;
    PWSTR tunnelNameCopy = NULL;
    UNICODE_STRING tunnelNameOwned = {0};
    PWGSPLIT_POLICY_ENTRY existingEntry;
    PWGSPLIT_DRIVER_STATS_RESPONSE output;
    NTSTATUS status;

    if (inputBuffer == NULL)
    {
        Irp->IoStatus.Information = 0;
        return STATUS_INVALID_PARAMETER;
    }
    if (StackLocation->Parameters.DeviceIoControl.OutputBufferLength < sizeof(*output))
    {
        Irp->IoStatus.Information = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }

    status = WgSplitValidateTunnelRequest(inputBuffer, StackLocation->Parameters.DeviceIoControl.InputBufferLength, &tunnelName);
    if (!NT_SUCCESS(status))
    {
        Irp->IoStatus.Information = 0;
        return status;
    }

    tunnelNameCopy = (PWSTR)ExAllocatePoolZero(NonPagedPoolNx, tunnelName.Length + sizeof(WCHAR), WGSPLITDRV_TAG);
    if (tunnelNameCopy == NULL)
    {
        Irp->IoStatus.Information = 0;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(tunnelNameCopy, tunnelName.Buffer, tunnelName.Length);
    tunnelNameOwned.Buffer = tunnelNameCopy;
    tunnelNameOwned.Length = tunnelName.Length;
    tunnelNameOwned.MaximumLength = tunnelName.Length + sizeof(WCHAR);

    output = (PWGSPLIT_DRIVER_STATS_RESPONSE)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(output, sizeof(*output));
    output->Version = WGSPLIT_POLICY_VERSION;

    ExAcquirePushLockShared(&DeviceExtension->PolicyLock);
    existingEntry = WgSplitFindPolicyLocked(DeviceExtension, &tunnelNameOwned);
    if (existingEntry != NULL)
    {
        output->Flags = WGSPLIT_STATS_FLAG_PRESENT | WGSPLIT_STATS_FLAG_APPLIED;
        output->Generation = existingEntry->Generation;
        output->MatchCount = (ULONGLONG)InterlockedCompareExchange64(&existingEntry->MatchCount, 0, 0);
        output->BlockCount = (ULONGLONG)InterlockedCompareExchange64(&existingEntry->BlockCount, 0, 0);
        if (DeviceExtension->WfpReady && DeviceExtension->RedirectHandle != NULL)
        {
            output->Flags |= WGSPLIT_STATS_FLAG_ENFORCING;
        }
    }
    ExReleasePushLockShared(&DeviceExtension->PolicyLock);
    ExFreePoolWithTag(tunnelNameCopy, WGSPLITDRV_TAG);

    Irp->IoStatus.Information = sizeof(*output);
    return STATUS_SUCCESS;
}

static VOID WgSplitFreePolicyEntry(_In_ PWGSPLIT_POLICY_ENTRY Entry)
{
    if (Entry == NULL)
    {
        return;
    }
    if (Entry->TunnelName.Buffer != NULL)
    {
        ExFreePoolWithTag(Entry->TunnelName.Buffer, WGSPLITDRV_TAG);
    }
    if (Entry->PolicyBlob != NULL)
    {
        ExFreePoolWithTag(Entry->PolicyBlob, WGSPLITDRV_TAG);
    }
    ExFreePoolWithTag(Entry, WGSPLITDRV_TAG);
}

static PWGSPLIT_POLICY_ENTRY WgSplitFindPolicyLocked(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _In_ PCUNICODE_STRING TunnelName)
{
    PLIST_ENTRY listEntry;

    for (listEntry = DeviceExtension->PolicyList.Flink; listEntry != &DeviceExtension->PolicyList; listEntry = listEntry->Flink)
    {
        PWGSPLIT_POLICY_ENTRY entry = CONTAINING_RECORD(listEntry, WGSPLIT_POLICY_ENTRY, ListEntry);
        if (RtlEqualUnicodeString(&entry->TunnelName, TunnelName, TRUE))
        {
            return entry;
        }
    }
    return NULL;
}

static NTSTATUS WgSplitApplyRedirectV4(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _In_ PWGSPLIT_POLICY_ENTRY PolicyEntry, _In_ const void *ClassifyContext, _Inout_ FWPS_CLASSIFY_OUT0 *ClassifyOut)
{
    NTSTATUS status;
    UINT64 classifyHandle = 0;
    FWPS_CONNECT_REQUEST0 *connectRequest = NULL;
    PWGSPLIT_REDIRECT_CONTEXT_V4 redirectContext = NULL;
    SOCKADDR_IN *remoteAddress;

    if (PolicyEntry->ProxyPid == 0 || PolicyEntry->ProxyPort == 0 || DeviceExtension->RedirectHandle == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }

    status = FwpsAcquireClassifyHandle0((void *)ClassifyContext, 0, &classifyHandle);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    status = FwpsAcquireWritableLayerDataPointer0(classifyHandle, 0, 0, (void **)&connectRequest, ClassifyOut);
    if (!NT_SUCCESS(status))
    {
        FwpsReleaseClassifyHandle0(classifyHandle);
        return status;
    }

    redirectContext = (PWGSPLIT_REDIRECT_CONTEXT_V4)ExAllocatePoolZero(NonPagedPoolNx, sizeof(*redirectContext), WGSPLITDRV_TAG);
    if (redirectContext == NULL)
    {
        FwpsReleaseClassifyHandle0(classifyHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    remoteAddress = (SOCKADDR_IN *)&connectRequest->remoteAddressAndPort;
    redirectContext->OriginalRemoteAddress = *remoteAddress;
    redirectContext->InterfaceLuid = PolicyEntry->InterfaceLuid;
    redirectContext->ProxyPid = PolicyEntry->ProxyPid;
    redirectContext->ProxyPort = PolicyEntry->ProxyPort;

    remoteAddress->sin_family = AF_INET;
    remoteAddress->sin_addr.s_addr = RtlUlongByteSwap(0x7F000001UL);
    remoteAddress->sin_port = RtlUshortByteSwap(PolicyEntry->ProxyPort);

    connectRequest->localRedirectTargetPID = PolicyEntry->ProxyPid;
    connectRequest->localRedirectHandle = DeviceExtension->RedirectHandle;
    connectRequest->localRedirectContext = redirectContext;
    connectRequest->localRedirectContextSize = sizeof(*redirectContext);

    FwpsApplyModifiedLayerData0(classifyHandle, connectRequest, 0);
    FwpsReleaseClassifyHandle0(classifyHandle);

    ClassifyOut->actionType = FWP_ACTION_PERMIT;
    ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    return STATUS_SUCCESS;
}

static BOOLEAN WgSplitIsProxyDestinationV4(_In_ const FWPS_INCOMING_VALUES0 *FixedValues, _In_opt_ const void *LayerData, _In_ PWGSPLIT_POLICY_ENTRY PolicyEntry)
{
    const FWPS_CONNECT_REQUEST0 *connectRequest;
    UINT32 remoteAddress;
    UINT16 remotePort;

    if (PolicyEntry == NULL || PolicyEntry->ProxyPort == 0)
    {
        return FALSE;
    }

    if (LayerData != NULL)
    {
        const SOCKADDR_IN *remoteSockaddr;

        connectRequest = (const FWPS_CONNECT_REQUEST0 *)LayerData;
        remoteSockaddr = (const SOCKADDR_IN *)&connectRequest->remoteAddressAndPort;
        if (remoteSockaddr->sin_family == AF_INET &&
            remoteSockaddr->sin_addr.s_addr == RtlUlongByteSwap(0x7F000001UL) &&
            RtlUshortByteSwap(remoteSockaddr->sin_port) == PolicyEntry->ProxyPort)
        {
            return TRUE;
        }
    }

    if (FixedValues == NULL)
    {
        return FALSE;
    }
    if (FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS].value.type != FWP_UINT32 ||
        FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT].value.type != FWP_UINT16)
    {
        return FALSE;
    }

    remoteAddress = FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS].value.uint32;
    remotePort = FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT].value.uint16;

    if (remotePort != PolicyEntry->ProxyPort && RtlUshortByteSwap(remotePort) != PolicyEntry->ProxyPort)
    {
        return FALSE;
    }

    return remoteAddress == 0x7F000001UL || remoteAddress == RtlUlongByteSwap(0x7F000001UL);
}

static NTSTATUS WgSplitApplyRedirectV6(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _In_ PWGSPLIT_POLICY_ENTRY PolicyEntry, _In_ const void *ClassifyContext, _Inout_ FWPS_CLASSIFY_OUT0 *ClassifyOut)
{
    NTSTATUS status;
    UINT64 classifyHandle = 0;
    FWPS_CONNECT_REQUEST0 *connectRequest = NULL;
    PWGSPLIT_REDIRECT_CONTEXT_V6 redirectContext = NULL;
    SOCKADDR_IN6 *remoteAddress;
    static const UCHAR loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

    if (PolicyEntry->ProxyPid == 0 || PolicyEntry->ProxyPort == 0 || DeviceExtension->RedirectHandle == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }

    status = FwpsAcquireClassifyHandle0((void *)ClassifyContext, 0, &classifyHandle);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    status = FwpsAcquireWritableLayerDataPointer0(classifyHandle, 0, 0, (void **)&connectRequest, ClassifyOut);
    if (!NT_SUCCESS(status))
    {
        FwpsReleaseClassifyHandle0(classifyHandle);
        return status;
    }

    redirectContext = (PWGSPLIT_REDIRECT_CONTEXT_V6)ExAllocatePoolZero(NonPagedPoolNx, sizeof(*redirectContext), WGSPLITDRV_TAG);
    if (redirectContext == NULL)
    {
        FwpsReleaseClassifyHandle0(classifyHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    remoteAddress = (SOCKADDR_IN6 *)&connectRequest->remoteAddressAndPort;
    redirectContext->OriginalRemoteAddress = *remoteAddress;
    redirectContext->InterfaceLuid = PolicyEntry->InterfaceLuid;
    redirectContext->ProxyPid = PolicyEntry->ProxyPid;
    redirectContext->ProxyPort = PolicyEntry->ProxyPort;

    remoteAddress->sin6_family = AF_INET6;
    RtlCopyMemory(&remoteAddress->sin6_addr, loopback, sizeof(loopback));
    remoteAddress->sin6_port = RtlUshortByteSwap(PolicyEntry->ProxyPort);

    connectRequest->localRedirectTargetPID = PolicyEntry->ProxyPid;
    connectRequest->localRedirectHandle = DeviceExtension->RedirectHandle;
    connectRequest->localRedirectContext = redirectContext;
    connectRequest->localRedirectContextSize = sizeof(*redirectContext);

    FwpsApplyModifiedLayerData0(classifyHandle, connectRequest, 0);
    FwpsReleaseClassifyHandle0(classifyHandle);

    ClassifyOut->actionType = FWP_ACTION_PERMIT;
    ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    return STATUS_SUCCESS;
}

static BOOLEAN WgSplitIsProxyDestinationV6(_In_ const FWPS_INCOMING_VALUES0 *FixedValues, _In_opt_ const void *LayerData, _In_ PWGSPLIT_POLICY_ENTRY PolicyEntry)
{
    static const UINT8 loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const FWPS_CONNECT_REQUEST0 *connectRequest;
    const FWP_BYTE_ARRAY16 *remoteAddress;
    UINT16 remotePort;

    if (PolicyEntry == NULL || PolicyEntry->ProxyPort == 0)
    {
        return FALSE;
    }

    if (LayerData != NULL)
    {
        const SOCKADDR_IN6 *remoteSockaddr;

        connectRequest = (const FWPS_CONNECT_REQUEST0 *)LayerData;
        remoteSockaddr = (const SOCKADDR_IN6 *)&connectRequest->remoteAddressAndPort;
        if (remoteSockaddr->sin6_family == AF_INET6 &&
            RtlUshortByteSwap(remoteSockaddr->sin6_port) == PolicyEntry->ProxyPort &&
            RtlCompareMemory(&remoteSockaddr->sin6_addr, loopback, sizeof(loopback)) == sizeof(loopback))
        {
            return TRUE;
        }
    }

    if (FixedValues == NULL)
    {
        return FALSE;
    }
    if (FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS].value.type != FWP_BYTE_ARRAY16_TYPE ||
        FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT].value.type != FWP_UINT16)
    {
        return FALSE;
    }

    remoteAddress = FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS].value.byteArray16;
    remotePort = FixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT].value.uint16;
    if (remoteAddress == NULL)
    {
        return FALSE;
    }
    if (remotePort != PolicyEntry->ProxyPort && RtlUshortByteSwap(remotePort) != PolicyEntry->ProxyPort)
    {
        return FALSE;
    }

    return RtlCompareMemory(remoteAddress->byteArray16, loopback, sizeof(loopback)) == sizeof(loopback);
}

static NTSTATUS WgSplitRegisterWfp(_In_ PDEVICE_OBJECT DeviceObject)
{
    NTSTATUS status;
    FWPM_SESSION0 session = {0};
    FWPM_PROVIDER0 provider = {0};
    FWPM_SUBLAYER0 sublayer = {0};
    FWPM_CALLOUT0 mCallout = {0};
    FWPM_FILTER0 filter = {0};
    FWPS_CALLOUT1 sCallout = {0};
    PWGSPLIT_DEVICE_EXTENSION deviceExtension = (PWGSPLIT_DEVICE_EXTENSION)DeviceObject->DeviceExtension;

    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"WireGuard Split Tunnel Session";

    deviceExtension->WfpStage = 1;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &deviceExtension->EngineHandle);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    deviceExtension->WfpStage = 2;
    status = FwpmTransactionBegin0(deviceExtension->EngineHandle, 0);
    if (!NT_SUCCESS(status))
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    deviceExtension->WfpStage = 3;
    provider.providerKey = WgSplitProviderGuid;
    provider.displayData.name = L"WireGuard Split Tunnel Provider";
    provider.serviceName = L"WireGuardSplitTunnelDriver";
    status = FwpmProviderAdd0(deviceExtension->EngineHandle, &provider, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS)
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    deviceExtension->WfpStage = 4;
    sublayer.subLayerKey = WgSplitSublayerGuid;
    sublayer.displayData.name = L"WireGuard Split Tunnel";
    sublayer.providerKey = (GUID *)&WgSplitProviderGuid;
    sublayer.weight = 0x100;
    status = FwpmSubLayerAdd0(deviceExtension->EngineHandle, &sublayer, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS)
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    deviceExtension->WfpStage = 5;
    sCallout.calloutKey = WgSplitCalloutAuthConnectV4Guid;
    sCallout.classifyFn = WgSplitClassifyAuthConnectV4;
    sCallout.notifyFn = WgSplitCalloutNotify;
    status = FwpsCalloutRegister1(DeviceObject, &sCallout, &deviceExtension->AuthConnectCalloutIdV4);
    if (!NT_SUCCESS(status))
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    deviceExtension->WfpStage = 6;
    RtlZeroMemory(&mCallout, sizeof(mCallout));
    mCallout.calloutKey = WgSplitCalloutAuthConnectV4Guid;
    mCallout.displayData.name = L"WireGuard Split Tunnel Auth Connect V4";
    mCallout.providerKey = (GUID *)&WgSplitProviderGuid;
    mCallout.applicableLayer = FWPM_LAYER_ALE_CONNECT_REDIRECT_V4;
    status = FwpmCalloutAdd0(deviceExtension->EngineHandle, &mCallout, NULL, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS)
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    deviceExtension->WfpStage = 7;
    RtlZeroMemory(&filter, sizeof(filter));
    filter.filterKey = WgSplitFilterAuthConnectV4Guid;
    filter.displayData.name = L"WireGuard Split Tunnel Filter V4";
    filter.providerKey = (GUID *)&WgSplitProviderGuid;
    filter.layerKey = FWPM_LAYER_ALE_CONNECT_REDIRECT_V4;
    filter.subLayerKey = WgSplitSublayerGuid;
    filter.weight.type = FWP_EMPTY;
    filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    filter.action.calloutKey = WgSplitCalloutAuthConnectV4Guid;
    filter.rawContext = (UINT64)(ULONG_PTR)deviceExtension;
    status = FwpmFilterAdd0(deviceExtension->EngineHandle, &filter, NULL, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS)
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    deviceExtension->WfpStage = 8;
    RtlZeroMemory(&sCallout, sizeof(sCallout));
    sCallout.calloutKey = WgSplitCalloutAuthConnectV6Guid;
    sCallout.classifyFn = WgSplitClassifyAuthConnectV6;
    sCallout.notifyFn = WgSplitCalloutNotify;
    status = FwpsCalloutRegister1(DeviceObject, &sCallout, &deviceExtension->AuthConnectCalloutIdV6);
    if (!NT_SUCCESS(status))
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    deviceExtension->WfpStage = 9;
    RtlZeroMemory(&mCallout, sizeof(mCallout));
    mCallout.calloutKey = WgSplitCalloutAuthConnectV6Guid;
    mCallout.displayData.name = L"WireGuard Split Tunnel Auth Connect V6";
    mCallout.providerKey = (GUID *)&WgSplitProviderGuid;
    mCallout.applicableLayer = FWPM_LAYER_ALE_CONNECT_REDIRECT_V6;
    status = FwpmCalloutAdd0(deviceExtension->EngineHandle, &mCallout, NULL, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS)
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    deviceExtension->WfpStage = 10;
    RtlZeroMemory(&filter, sizeof(filter));
    filter.filterKey = WgSplitFilterAuthConnectV6Guid;
    filter.displayData.name = L"WireGuard Split Tunnel Filter V6";
    filter.providerKey = (GUID *)&WgSplitProviderGuid;
    filter.layerKey = FWPM_LAYER_ALE_CONNECT_REDIRECT_V6;
    filter.subLayerKey = WgSplitSublayerGuid;
    filter.weight.type = FWP_EMPTY;
    filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    filter.action.calloutKey = WgSplitCalloutAuthConnectV6Guid;
    filter.rawContext = (UINT64)(ULONG_PTR)deviceExtension;
    status = FwpmFilterAdd0(deviceExtension->EngineHandle, &filter, NULL, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS)
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    deviceExtension->WfpStage = 11;
    status = FwpmTransactionCommit0(deviceExtension->EngineHandle);
    if (!NT_SUCCESS(status))
    {
        WgSplitUnregisterWfp(deviceExtension);
        return status;
    }

    return STATUS_SUCCESS;
}

static VOID WgSplitUnregisterWfp(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension)
{
    if (DeviceExtension->EngineHandle != NULL)
    {
        FwpmFilterDeleteByKey0(DeviceExtension->EngineHandle, &WgSplitFilterAuthConnectV4Guid);
        FwpmFilterDeleteByKey0(DeviceExtension->EngineHandle, &WgSplitFilterAuthConnectV6Guid);
        FwpmCalloutDeleteByKey0(DeviceExtension->EngineHandle, &WgSplitCalloutAuthConnectV4Guid);
        FwpmCalloutDeleteByKey0(DeviceExtension->EngineHandle, &WgSplitCalloutAuthConnectV6Guid);
        FwpmSubLayerDeleteByKey0(DeviceExtension->EngineHandle, &WgSplitSublayerGuid);
        FwpmProviderDeleteByKey0(DeviceExtension->EngineHandle, &WgSplitProviderGuid);
    }
    if (DeviceExtension->AuthConnectCalloutIdV4 != 0)
    {
        FwpsCalloutUnregisterById0(DeviceExtension->AuthConnectCalloutIdV4);
        DeviceExtension->AuthConnectCalloutIdV4 = 0;
    }
    if (DeviceExtension->AuthConnectCalloutIdV6 != 0)
    {
        FwpsCalloutUnregisterById0(DeviceExtension->AuthConnectCalloutIdV6);
        DeviceExtension->AuthConnectCalloutIdV6 = 0;
    }
    if (DeviceExtension->EngineHandle != NULL)
    {
        FwpmEngineClose0(DeviceExtension->EngineHandle);
        DeviceExtension->EngineHandle = NULL;
    }
    DeviceExtension->WfpReady = FALSE;
}

static PWGSPLIT_POLICY_ENTRY WgSplitFindMatchingPolicyForApp(_In_ PWGSPLIT_DEVICE_EXTENSION DeviceExtension, _In_reads_bytes_opt_(AppId->size) const FWP_BYTE_BLOB *AppId)
{
    PLIST_ENTRY listEntry;
    PWGSPLIT_POLICY_ENTRY matchedEntry = NULL;

    if (AppId == NULL || AppId->data == NULL || AppId->size < sizeof(WCHAR))
    {
        return NULL;
    }

    ExAcquirePushLockShared(&DeviceExtension->PolicyLock);
    for (listEntry = DeviceExtension->PolicyList.Flink; listEntry != &DeviceExtension->PolicyList; listEntry = listEntry->Flink)
    {
        PWGSPLIT_POLICY_ENTRY entry = CONTAINING_RECORD(listEntry, WGSPLIT_POLICY_ENTRY, ListEntry);
        if (WgSplitPolicyMatchesAppIdLocked(entry, AppId))
        {
            InterlockedIncrement64(&entry->MatchCount);
            matchedEntry = entry;
            break;
        }
    }
    ExReleasePushLockShared(&DeviceExtension->PolicyLock);

    return matchedEntry;
}

static BOOLEAN WgSplitPolicyMatchesAppIdLocked(_In_ PWGSPLIT_POLICY_ENTRY PolicyEntry, _In_reads_bytes_opt_(AppId->size) const FWP_BYTE_BLOB *AppId)
{
    const WGSPLIT_DRIVER_POLICY_HEADER *header = (const WGSPLIT_DRIVER_POLICY_HEADER *)PolicyEntry->PolicyBlob;
    const WGSPLIT_DRIVER_APP_RECORD *records;
    ULONG index;

    if (PolicyEntry->PolicyBlobSize < sizeof(*header) || header->AppCount == 0 || header->AppsOffset >= PolicyEntry->PolicyBlobSize)
    {
        return FALSE;
    }

    records = (const WGSPLIT_DRIVER_APP_RECORD *)((const UCHAR *)PolicyEntry->PolicyBlob + header->AppsOffset);
    for (index = 0; index < header->AppCount; ++index)
    {
        const UCHAR *storedAppId;
        if (records[index].AppIdSize == 0 || !WgSplitRangeIsWithin(PolicyEntry->PolicyBlobSize, records[index].AppIdOffset, records[index].AppIdSize))
        {
            continue;
        }
        if (records[index].AppIdSize != AppId->size)
        {
            continue;
        }
        storedAppId = (const UCHAR *)PolicyEntry->PolicyBlob + records[index].AppIdOffset;
        if (RtlCompareMemory(storedAppId, AppId->data, AppId->size) == AppId->size)
        {
            return TRUE;
        }
    }

    return FALSE;
}

static NTSTATUS WgSplitValidatePolicyBuffer(_In_reads_bytes_(InputLength) const UCHAR *InputBuffer, _In_ ULONG InputLength, _Out_ const WGSPLIT_DRIVER_POLICY_HEADER **Header, _Out_ UNICODE_STRING *TunnelName)
{
    const WGSPLIT_DRIVER_POLICY_HEADER *header;
    ULONG index;

    if (InputLength < sizeof(*header))
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    header = (const WGSPLIT_DRIVER_POLICY_HEADER *)InputBuffer;
    if (header->Magic != WGSPLIT_POLICY_MAGIC)
    {
        return STATUS_INVALID_PARAMETER;
    }
    if (header->Version != WGSPLIT_POLICY_VERSION)
    {
        return STATUS_REVISION_MISMATCH;
    }
    if (header->TotalSize != InputLength)
    {
        return STATUS_INVALID_BUFFER_SIZE;
    }
    if (header->AppsOffset < sizeof(*header) || header->DnsOffset < header->AppsOffset)
    {
        return STATUS_INVALID_PARAMETER;
    }
    if (!WgSplitRangeIsWithin(InputLength, header->AppsOffset, header->AppCount * sizeof(WGSPLIT_DRIVER_APP_RECORD)))
    {
        return STATUS_INVALID_PARAMETER;
    }
    if (!WgSplitRangeIsWithin(InputLength, header->DnsOffset, header->DnsCount * sizeof(WGSPLIT_DRIVER_DNS_RECORD)))
    {
        return STATUS_INVALID_PARAMETER;
    }

    if (!NT_SUCCESS(WgSplitValidateUnicodeField(InputBuffer, InputLength, header->TunnelNameOffset, header->TunnelNameSize, TunnelName)))
    {
        return STATUS_INVALID_PARAMETER;
    }

    for (index = 0; index < header->AppCount; ++index)
    {
        const WGSPLIT_DRIVER_APP_RECORD *record = (const WGSPLIT_DRIVER_APP_RECORD *)(InputBuffer + header->AppsOffset + index * sizeof(WGSPLIT_DRIVER_APP_RECORD));
        if (record->AppIdSize == 0 || !WgSplitRangeIsWithin(InputLength, record->AppIdOffset, record->AppIdSize))
        {
            return STATUS_INVALID_PARAMETER;
        }
    }

    *Header = header;
    return STATUS_SUCCESS;
}

static NTSTATUS WgSplitValidateTunnelRequest(_In_reads_bytes_(InputLength) const UCHAR *InputBuffer, _In_ ULONG InputLength, _Out_ UNICODE_STRING *TunnelName)
{
    const WGSPLIT_DRIVER_TUNNEL_REQUEST *request;

    if (InputLength < sizeof(*request))
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    request = (const WGSPLIT_DRIVER_TUNNEL_REQUEST *)InputBuffer;
    if (request->Version != WGSPLIT_POLICY_VERSION)
    {
        return STATUS_REVISION_MISMATCH;
    }
    if (request->TotalSize != InputLength)
    {
        return STATUS_INVALID_BUFFER_SIZE;
    }

    return WgSplitValidateUnicodeField(InputBuffer, InputLength, request->TunnelNameOffset, request->TunnelNameSize, TunnelName);
}

static NTSTATUS WgSplitValidateUnicodeField(_In_reads_bytes_(BufferLength) const UCHAR *Buffer, _In_ ULONG BufferLength, _In_ ULONG Offset, _In_ ULONG Size, _Out_ UNICODE_STRING *StringValue)
{
    if (Size < sizeof(WCHAR) || (Size % sizeof(WCHAR)) != 0)
    {
        return STATUS_INVALID_PARAMETER;
    }
    if (!WgSplitRangeIsWithin(BufferLength, Offset, Size))
    {
        return STATUS_INVALID_PARAMETER;
    }

    StringValue->Buffer = (PWSTR)(Buffer + Offset);
    StringValue->Length = (USHORT)(Size - sizeof(WCHAR));
    StringValue->MaximumLength = (USHORT)Size;

    if (StringValue->Buffer[StringValue->Length / sizeof(WCHAR)] != L'\0')
    {
        return STATUS_INVALID_PARAMETER;
    }

    return STATUS_SUCCESS;
}

static BOOLEAN WgSplitRangeIsWithin(_In_ ULONG TotalLength, _In_ ULONG Offset, _In_ ULONG Size)
{
    if (Offset > TotalLength)
    {
        return FALSE;
    }
    if (Size > TotalLength - Offset)
    {
        return FALSE;
    }
    return TRUE;
}
