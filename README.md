# SSDTScanner: SSDT 篡改检测与分析系统

本工程提供了一套基于 Windows 内核驱动的 SSDT (System Service Descriptor Table) 篡改检测与分析系统。系统分为内核态检测驱动（`SSDTScanner.sys`）、用户态控制程序（`SSDTScannerApp.exe`）以及用于功能验证的模拟恶意驱动（`MalwareHook.sys`）。

本项目采用 **Visual Studio 2017** 和 **Windows Driver Kit (WDK) 10** 进行开发，适用于 Windows 10 x64 操作系统。

---

## 1. 目录结构说明

```text
SSDTScanner/
├── inc/
│   └── shared_defs.h         // 驱动与用户态程序共享的头文件（数据结构、IOCTL定义）
├── driver/
│   └── SSDTScanner.c         // 内核态检测驱动源码
├── app/
│   └── SSDTScannerApp.cpp    // 用户态控制程序源码
├── malware/
│   └── MalwareHook.c         // 模拟恶意篡改行为的测试驱动源码
└── README.md                 // 编译与测试使用指南
```

---

## 2. 编译步骤 (Visual Studio 2017)

### 2.1 环境准备
1. 安装 **Visual Studio 2017**，并在安装时勾选“使用 C++ 的桌面开发”。
2. 安装与目标系统匹配的 **Windows 10 SDK**。
3. 安装与 SDK 版本匹配的 **WDK for Windows 10**（安装后 WDK 会自动集成驱动开发模板到 VS2017 中）。

### 2.2 编译内核检测驱动 (`SSDTScanner.sys`)
1. 打开 VS2017，选择 **文件 -> 新建 -> 项目**。
2. 在模板中选择 **Visual C++ -> Windows Driver -> Empty WDM Driver**，项目命名为 `SSDTScanner`。
3. 将 `driver/SSDTScanner.c` 和 `inc/shared_defs.h` 添加到项目中（右键“源文件”-> 添加现有项）。
4. 右键项目选择 **属性 (Properties)**，进行如下配置：
   - **配置 (Configuration)**：选择 `Release` 或 `Debug`
   - **平台 (Platform)**：选择 `x64`
   - **Driver Settings -> General -> Target OS Version**：选择 `Windows 10`
   - **Driver Settings -> General -> Target Platform**：选择 `Desktop`
   - **C/C++ -> 常规 -> 警告等级**：建议设置为 `Level 3 (/W3)`
   - **链接器 -> 高级 -> 启用大地址**：选择 `是 (/LARGEADDRESSAWARE)`
5. 右键项目，选择 **生成 (Build)**，在输出目录（如 `x64\Release\`）中获取 `SSDTScanner.sys`。

### 2.3 编译模拟恶意驱动 (`MalwareHook.sys`)
1. 参考上述 2.2 节的步骤，新建一个名为 `MalwareHook` 的 **Empty WDM Driver** 项目。
2. 将 `malware/MalwareHook.c` 添加到项目中。
3. 按照相同的属性配置（`x64`，`Windows 10`，`Desktop`）进行设置。
4. 生成项目，获取 `MalwareHook.sys`。

### 2.4 编译用户态控制程序 (`SSDTScannerApp.exe`)
1. 在 VS2017 中选择 **文件 -> 新建 -> 项目**。
2. 选择 **Visual C++ -> Windows 控制台应用程序**，项目命名为 `SSDTScannerApp`。
3. 将 `app/SSDTScannerApp.cpp` 和 `inc/shared_defs.h` 添加到项目中。
4. 右键项目选择 **属性 (Properties)**，进行如下配置：
   - **配置 (Configuration)**：选择 `Release` 或 `Debug`
   - **平台 (Platform)**：选择 `x64`
   - **C/C++ -> 预编译头**：选择 `不使用预编译头`
5. 生成项目，获取 `SSDTScannerApp.exe`。

---

## 3. 测试步骤

**⚠️ 警告：测试驱动直接操作内核底层结构，存在蓝屏（BSOD）风险。严禁在生产环境中进行测试，请务必在虚拟机（如 VMware、VirtualBox）中执行以下步骤！**

### 3.1 准备测试环境 (Windows 10 x64 虚拟机)
1. 启动 Windows 10 x64 虚拟机。
2. 开启测试模式以允许加载未签名的驱动。以管理员身份运行 CMD，执行以下命令：
   ```cmd
   bcdedit /set testsigning on
   ```
3. 重启虚拟机使设置生效。重启后，桌面右下角应出现“测试模式”水印。
4. 将编译生成的三个文件拷贝到虚拟机中（例如拷贝到 `C:\Test\` 目录下）：
   - `SSDTScanner.sys`
   - `MalwareHook.sys`
   - `SSDTScannerApp.exe`

### 3.2 部署检测系统并建立基线
1. 以管理员身份运行 CMD。
2. 创建并启动检测驱动服务：
   ```cmd
   sc create SSDTScanner type= kernel binPath= "C:\Test\SSDTScanner.sys"
   sc start SSDTScanner
   ```
3. 运行用户态控制程序：
   ```cmd
   C:\Test\SSDTScannerApp.exe
   ```
4. **预期结果**：系统处于干净状态，程序应输出 `Total SSDT Hooks Detected: 0` 以及 `System SSDT is clean.` 的提示。

### 3.3 注入恶意样本并验证检测功能
1. 保持检测驱动运行，在管理员 CMD 中加载模拟恶意驱动：
   ```cmd
   sc create MalwareHook type= kernel binPath= "C:\Test\MalwareHook.sys"
   sc start MalwareHook
   ```
   *(注：该驱动加载时，会主动将 SSDT 表中索引为 `0x0113` 的函数偏移量修改为指向自身恶意函数的偏移。)*
2. 再次运行用户态控制程序发起扫描：
   ```cmd
   C:\Test\SSDTScannerApp.exe
   ```
3. **验证结果**：
   控制程序应成功捕获到篡改行为，并输出类似以下结构化信息：
   ```text
   [*] Total SSDT Hooks Detected: 1
   [-] WARNING: Malicious SSDT modifications found!
   ---------------------------------------------------------------------------------
   Index      | Original Addr      | Current Addr       | Detection Time
   ---------------------------------------------------------------------------------
   0x00000113 | 0x0000000000000000 | 0xFFFFF80112345678 | 2026-04-14 10:30:45.123
   ```
   - **Index**: 验证是否提取了被篡改的系统服务索引（应为 `0x0113`）。
   - **Current Addr**: 验证当前地址是否为被篡改后的恶意地址（属于 `MalwareHook.sys` 的模块范围）。
   - **Detection Time**: 验证是否准确记录了发现该篡改行为的系统时间戳。

### 3.4 环境清理与恢复
测试验证完成后，请按以下顺序卸载驱动，以恢复系统状态并避免蓝屏：
```cmd
:: 1. 先停止并删除恶意驱动 (卸载时会自动恢复 SSDT 原始表项)
sc stop MalwareHook
sc delete MalwareHook

:: 2. 再停止并删除检测驱动
sc stop SSDTScanner
sc delete SSDTScanner
```
