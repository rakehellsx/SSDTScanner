#include <windows.h>
#include <stdio.h>
#include <iostream>
#include "../inc/shared_defs.h"

// -------------------------------------------------------------------------
// 封装与驱动通信的客户端类
// -------------------------------------------------------------------------
class SSDTScannerClient {
private:
    HANDLE m_hDevice;
    LPCWSTR m_symLinkName;

public:
    SSDTScannerClient() : m_hDevice(INVALID_HANDLE_VALUE), m_symLinkName(USER_DEVICE_NAME) {}

    ~SSDTScannerClient() {
        Disconnect();
    }

    // 连接到驱动设备
    bool Connect() {
        m_hDevice = CreateFileW(
            m_symLinkName,
            GENERIC_READ | GENERIC_WRITE,
            0,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );

        if (m_hDevice == INVALID_HANDLE_VALUE) {
            printf("[-] Failed to connect to SSDT Scanner driver. Error: %lu\n", GetLastError());
            return false;
        }
        printf("[+] Successfully connected to SSDT Scanner driver.\n");
        return true;
    }

    void Disconnect() {
        if (m_hDevice != INVALID_HANDLE_VALUE) {
            CloseHandle(m_hDevice);
            m_hDevice = INVALID_HANDLE_VALUE;
            printf("[+] Disconnected from driver.\n");
        }
    }

    // 发起 SSDT 扫描请求
    bool ScanSSDT(SSDT_DETECTION_RESULT& result) {
        if (m_hDevice == INVALID_HANDLE_VALUE) return false;

        DWORD bytesReturned = 0;
        ZeroMemory(&result, sizeof(SSDT_DETECTION_RESULT));

        BOOL bRet = DeviceIoControl(
            m_hDevice,
            IOCTL_SSDT_SCAN,
            NULL,
            0,
            &result,
            sizeof(SSDT_DETECTION_RESULT),
            &bytesReturned,
            NULL
        );

        if (!bRet) {
            printf("[-] DeviceIoControl failed. Error: %lu\n", GetLastError());
            return false;
        }

        return true;
    }
};

// -------------------------------------------------------------------------
// 辅助函数
// -------------------------------------------------------------------------

// 将系统时间转换为本地可读时间格式
void PrintTimeStamp(LARGE_INTEGER systemTime) {
    FILETIME localFileTime;
    SYSTEMTIME sysTime;

    // LARGE_INTEGER 可以直接强制转换为 FILETIME (因为内存布局一致)
    FileTimeToLocalFileTime((FILETIME*)&systemTime, &localFileTime);
    FileTimeToSystemTime(&localFileTime, &sysTime);

    printf("%04d-%02d-%02d %02d:%02d:%02d.%03d",
        sysTime.wYear, sysTime.wMonth, sysTime.wDay,
        sysTime.wHour, sysTime.wMinute, sysTime.wSecond,
        sysTime.wMilliseconds);
}

// 格式化输出检测结果
void DisplayScanResults(const SSDT_DETECTION_RESULT& result) {
    printf("\n=================================================================================\n");
    printf("[*] SSDT Scan Completed.\n");
    printf("[*] Total SSDT Hooks Detected: %lu\n", result.HookCount);
    
    if (result.HookCount == 0) {
        printf("[+] System SSDT is clean. No modifications detected.\n");
    } else {
        printf("[-] WARNING: Malicious SSDT modifications found!\n");
        printf("---------------------------------------------------------------------------------\n");
        printf("%-10s | %-18s | %-18s | %-25s\n", "Index", "Original Addr", "Current Addr", "Detection Time");
        printf("---------------------------------------------------------------------------------\n");

        for (ULONG i = 0; i < result.HookCount; i++) {
            const SSDT_HOOK_RECORD& record = result.Records[i];
            printf("0x%08X | 0x%016llX | 0x%016llX | ", 
                record.FunctionIndex, 
                record.OriginalAddress, 
                record.CurrentAddress);
            PrintTimeStamp(record.TimeStamp);
            printf("\n");
        }
    }
    printf("=================================================================================\n\n");
}

// -------------------------------------------------------------------------
// 主程序入口
// -------------------------------------------------------------------------
int main() {
    printf("SSDT Modification Detection Tool (User Mode Client)\n");
    printf("---------------------------------------------------\n");

    SSDTScannerClient client;

    // 1. 连接驱动
    if (!client.Connect()) {
        printf("\n[!] Please ensure the SSDTScanner.sys driver is loaded and running.\n");
        printf("[!] You may need Administrator privileges to communicate with the driver.\n");
        system("pause");
        return 1;
    }

    // 2. 执行扫描
    printf("[*] Initiating SSDT scan...\n");
    SSDT_DETECTION_RESULT scanResult;
    
    if (client.ScanSSDT(scanResult)) {
        // 3. 展示结果
        DisplayScanResults(scanResult);
        
        // 4. (可选) 此处可将结果写入日志文件或上报至集中管理平台
        // SaveResultsToLogFile(scanResult);
    } else {
        printf("[-] SSDT scan failed. Please check driver status.\n");
    }

    client.Disconnect();
    system("pause");
    return 0;
}
