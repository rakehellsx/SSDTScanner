#include <ntddk.h>
#include <windef.h>
#include <intrin.h>
#include "../inc/shared_defs.h"

#pragma intrinsic(__readmsr)

// -------------------------------------------------------------------------
// 内部数据结构定义
// -------------------------------------------------------------------------

#pragma pack(push, 1)
typedef struct _SYSTEM_SERVICE_TABLE {
    PVOID  ServiceTableBase;
    PVOID  ServiceCounterTableBase;
    ULONGLONG NumberOfServices;
    PVOID  ParamTableBase;
} SYSTEM_SERVICE_TABLE, *PSYSTEM_SERVICE_TABLE;
#pragma pack(pop)

// -------------------------------------------------------------------------
// 全局变量
// -------------------------------------------------------------------------

PVOID g_SSDTBase = NULL;
ULONGLONG g_NumberOfServices = 0;
ULONGLONG g_NtBase = 0;
ULONGLONG g_NtSize = 0;

// -------------------------------------------------------------------------
// 辅助函数声明
// -------------------------------------------------------------------------

ULONGLONG Get_SSDT_Base();
ULONGLONG GetSSDTFunctionAddress(ULONGLONG Index);
BOOLEAN IsAddressInKernelModule(ULONGLONG Address);
NTSTATUS PerformSSDTScan(PSSDT_DETECTION_RESULT ResultBuffer);
NTSTATUS GetNtoskrnlBase(PULONGLONG pBase, PULONGLONG pSize);

// -------------------------------------------------------------------------
// 核心实现
// -------------------------------------------------------------------------

// 获取 x64 系统下 SSDT 基址
ULONGLONG Get_SSDT_Base()
{
    // 读取 MSR 寄存器 C0000082 获取 KiSystemCall64 的地址
    PUCHAR Base = (PUCHAR)__readmsr(0xC0000082);
    PUCHAR Address = Base + 0x500; // 搜索范围适当扩大
    PUCHAR i = NULL;
    UCHAR b1 = 0, b2 = 0, b3 = 0;
    ULONG templong = 0;
    ULONGLONG addr = 0;

    for (i = Base; i < Address; i++)
    {
        if (MmIsAddressValid(i) && MmIsAddressValid(i + 1) && MmIsAddressValid(i + 2))
        {
            b1 = *i; b2 = *(i + 1); b3 = *(i + 2);
            // 匹配特征码: 4c 8d 15 (lea r10, [KeServiceDescriptorTable])
            if (b1 == 0x4c && b2 == 0x8d && b3 == 0x15)
            {
                memcpy(&templong, i + 3, 4);
                addr = (ULONGLONG)templong + (ULONGLONG)i + 7;
                return addr;
            }
        }
    }
    return 0;
}

// 获取 SSDT 表中指定索引的绝对地址
ULONGLONG GetSSDTFunctionAddress(ULONGLONG Index)
{
    LONG dwTemp = 0;
    ULONGLONG qwTemp = 0, stb = 0, ret = 0;
    PSYSTEM_SERVICE_TABLE ssdt = (PSYSTEM_SERVICE_TABLE)g_SSDTBase;
    
    if (!ssdt) return 0;
    
    stb = (ULONGLONG)(ssdt->ServiceTableBase);
    qwTemp = stb + 4 * Index;
    dwTemp = *(PLONG)qwTemp;
    dwTemp = dwTemp >> 4; // x64 下偏移量右移 4 位
    ret = stb + (LONG64)dwTemp;
    
    return ret;
}

// 粗略判断地址是否在系统内核模块内 (仅做演示，实际需遍历所有合法系统模块)
BOOLEAN IsAddressInKernelModule(ULONGLONG Address)
{
    // 假设 g_NtBase 和 g_NtSize 已经正确初始化
    // 在真实安全产品中，这里应该是一个合法的模块地址区间列表
    // 为了演示 SSDT Hook 检测，我们只要发现它不在 ntoskrnl.exe 中，就认为是可疑的
    if (g_NtBase != 0 && g_NtSize != 0) {
        if (Address >= g_NtBase && Address <= (g_NtBase + g_NtSize)) {
            return TRUE;
        }
        return FALSE;
    }
    // 如果无法获取内核基址，则默认返回 TRUE (避免误报)
    return TRUE;
}

// 核心扫描逻辑
NTSTATUS PerformSSDTScan(PSSDT_DETECTION_RESULT ResultBuffer)
{
    if (!g_SSDTBase) {
        DbgPrint("[SSDTScanner] SSDT Base is NULL, cannot scan.\n");
        return STATUS_UNSUCCESSFUL;
    }
    
    PSYSTEM_SERVICE_TABLE ssdt = (PSYSTEM_SERVICE_TABLE)g_SSDTBase;
    ULONG hookCount = 0;
    
    DbgPrint("[SSDTScanner] Starting scan for %llu services...\n", ssdt->NumberOfServices);

    for (ULONG i = 0; i < ssdt->NumberOfServices; i++)
    {
        ULONGLONG currentAddr = GetSSDTFunctionAddress(i);
        
        // 检测是否被篡改
        if (!IsAddressInKernelModule(currentAddr))
        {
            if (hookCount < MAX_HOOK_RECORD)
            {
                ResultBuffer->Records[hookCount].FunctionIndex = i;
                ResultBuffer->Records[hookCount].CurrentAddress = currentAddr;
                
                // 获取当前系统时间作为发现篡改的时间戳
                KeQuerySystemTime(&ResultBuffer->Records[hookCount].TimeStamp);
                
                // 注意：在实际产品中，OriginalAddress 需要从磁盘上的 ntoskrnl.exe 文件中解析出原始偏移
                // 此处作为原型演示，我们将 OriginalAddress 记录为 0 或者当前检测到的基址
                ResultBuffer->Records[hookCount].OriginalAddress = 0; 
                
                DbgPrint("[SSDTScanner] HOOK DETECTED! Index: 0x%X, Addr: 0x%llX\n", i, currentAddr);
                hookCount++;
            }
        }
    }
    
    ResultBuffer->HookCount = hookCount;
    DbgPrint("[SSDTScanner] Scan completed. Total hooks found: %lu\n", hookCount);
    return STATUS_SUCCESS;
}

// -------------------------------------------------------------------------
// 驱动分发与入口点
// -------------------------------------------------------------------------

NTSTATUS DriverDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DriverDispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    NTSTATUS status = STATUS_SUCCESS;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG controlCode = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG outLength = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    
    Irp->IoStatus.Information = 0;
    
    switch (controlCode)
    {
        case IOCTL_SSDT_SCAN:
        {
            if (outLength >= sizeof(SSDT_DETECTION_RESULT))
            {
                PSSDT_DETECTION_RESULT pResult = (PSSDT_DETECTION_RESULT)Irp->AssociatedIrp.SystemBuffer;
                RtlZeroMemory(pResult, sizeof(SSDT_DETECTION_RESULT));
                
                status = PerformSSDTScan(pResult);
                if (NT_SUCCESS(status)) {
                    Irp->IoStatus.Information = sizeof(SSDT_DETECTION_RESULT);
                }
            }
            else {
                DbgPrint("[SSDTScanner] Output buffer too small.\n");
                status = STATUS_BUFFER_TOO_SMALL;
            }
            break;
        }
        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
    }
    
    Irp->IoStatus.Status = status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symLinkName;
    RtlInitUnicodeString(&symLinkName, SYMBOLIC_LINK_NAME);
    IoDeleteSymbolicLink(&symLinkName);
    IoDeleteDevice(DriverObject->DeviceObject);
    DbgPrint("[SSDTScanner] Driver Unloaded.\n");
}

// 获取 ntoskrnl 基址和大小的简单实现（依赖 ZwQuerySystemInformation）
typedef enum _SYSTEM_INFORMATION_CLASS {
    SystemModuleInformation = 11
} SYSTEM_INFORMATION_CLASS;

typedef struct _SYSTEM_MODULE_INFORMATION_ENTRY {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} SYSTEM_MODULE_INFORMATION_ENTRY, *PSYSTEM_MODULE_INFORMATION_ENTRY;

typedef struct _SYSTEM_MODULE_INFORMATION {
    ULONG Count;
    SYSTEM_MODULE_INFORMATION_ENTRY Module[1];
} SYSTEM_MODULE_INFORMATION, *PSYSTEM_MODULE_INFORMATION;

__declspec(dllimport) NTSTATUS ZwQuerySystemInformation(
    SYSTEM_INFORMATION_CLASS SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

NTSTATUS GetNtoskrnlBase(PULONGLONG pBase, PULONGLONG pSize)
{
    ULONG needSize = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &needSize);
    if (status != STATUS_INFO_LENGTH_MISMATCH) return status;

    PVOID buffer = ExAllocatePoolWithTag(NonPagedPool, needSize, 'kdSS');
    if (!buffer) return STATUS_INSUFFICIENT_RESOURCES;

    status = ZwQuerySystemInformation(SystemModuleInformation, buffer, needSize, &needSize);
    if (NT_SUCCESS(status)) {
        PSYSTEM_MODULE_INFORMATION pSysModInfo = (PSYSTEM_MODULE_INFORMATION)buffer;
        if (pSysModInfo->Count > 0) {
            // 第一个模块通常是 ntoskrnl.exe
            *pBase = (ULONGLONG)pSysModInfo->Module[0].ImageBase;
            *pSize = (ULONGLONG)pSysModInfo->Module[0].ImageSize;
            DbgPrint("[SSDTScanner] Kernel Base: 0x%llX, Size: 0x%llX\n", *pBase, *pSize);
        }
    }
    
    ExFreePoolWithTag(buffer, 'kdSS');
    return status;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS status;
    UNICODE_STRING deviceName, symLinkName;
    PDEVICE_OBJECT deviceObject;

    DbgPrint("[SSDTScanner] Driver Loaded.\n");

    RtlInitUnicodeString(&deviceName, DRIVER_NAME);
    RtlInitUnicodeString(&symLinkName, SYMBOLIC_LINK_NAME);

    status = IoCreateDevice(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &deviceObject);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[SSDTScanner] IoCreateDevice failed.\n");
        return status;
    }

    status = IoCreateSymbolicLink(&symLinkName, &deviceName);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[SSDTScanner] IoCreateSymbolicLink failed.\n");
        IoDeleteDevice(deviceObject);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = DriverDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DriverDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DriverDispatchDeviceControl;
    DriverObject->DriverUnload = DriverUnload;

    // 初始化：获取 ntoskrnl.exe 基址
    GetNtoskrnlBase(&g_NtBase, &g_NtSize);

    // 初始化：获取 SSDT 基址
    g_SSDTBase = (PVOID)Get_SSDT_Base();
    if (g_SSDTBase) {
        g_NumberOfServices = ((PSYSTEM_SERVICE_TABLE)g_SSDTBase)->NumberOfServices;
        DbgPrint("[SSDTScanner] SSDT Base found at: %p, Services: %llu\n", g_SSDTBase, g_NumberOfServices);
    } else {
        DbgPrint("[SSDTScanner] ERROR: Failed to locate SSDT Base.\n");
    }

    return STATUS_SUCCESS;
}
