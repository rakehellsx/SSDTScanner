#ifndef _SHARED_DEFS_H_
#define _SHARED_DEFS_H_

//
// 驱动名称和符号链接名称
//
#define DRIVER_NAME L"\\Device\\SSDTSecScanner"
#define SYMBOLIC_LINK_NAME L"\\DosDevices\\SSDTSecScanner"
#define USER_DEVICE_NAME L"\\\\.\\SSDTSecScanner"

//
// 定义与驱动通信的 IOCTL 控制码
// FILE_DEVICE_UNKNOWN (0x00000022)
//
#define IOCTL_SSDT_SCAN CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

//
// 最大记录数量
//
#define MAX_HOOK_RECORD 256

//
// 单条篡改记录结构
//
typedef struct _SSDT_HOOK_RECORD {
    ULONG  FunctionIndex;        // 被篡改的系统服务函数索引号
    ULONGLONG OriginalAddress;   // 原始系统函数绝对地址
    ULONGLONG CurrentAddress;    // 当前(被恶意篡改后)的函数绝对地址
    LARGE_INTEGER TimeStamp;     // 发现篡改行为的系统时间戳
} SSDT_HOOK_RECORD, *PSSDT_HOOK_RECORD;

//
// 传递给用户态的检测结果集合
//
typedef struct _SSDT_DETECTION_RESULT {
    ULONG HookCount;             // 发现的篡改事件总数
    SSDT_HOOK_RECORD Records[MAX_HOOK_RECORD]; // 篡改记录详情数组
} SSDT_DETECTION_RESULT, *PSSDT_DETECTION_RESULT;

#endif // _SHARED_DEFS_H_
