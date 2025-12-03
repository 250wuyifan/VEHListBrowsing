## VEH List Browsing

基于 `ntdll` 内部实现的 Vectored Exception Handler (VEH) 链表枚举 PoC 项目。

本项目对应的 GitHub 仓库为：[VEHListBrowsing](https://github.com/250wuyifan/VEHListBrowsing)。

---

## 📋 项目简介

**VEHListBrowsing** 用一个精简的 C 程序演示：

- 使用官方 API `AddVectoredExceptionHandler` 注册两个 VEH；
- 逆向还原 `RTL_VECTORED_HANDLER_ENTRY` 结构和链表头位置；
- 结合 `ProcessCookie` 对 handler 指针进行解码；
- 在用户态安全地 **枚举 ntdll 内部维护的 VEH / VCH 双向循环链表**；
- 通过一次访问异常验证 VEH 调用顺序。

这是你在《ntdll VEH 链表内部实现分析》逆向文章中的 **配套 PoC 工程**，用于直观验证链表结构和编码规则的正确性。

---

## 🏗 项目结构

```text
VehLianBiao/
├── VehLianBiao.sln               # Visual Studio 解决方案
├── VehLianBiao/                  # 工程目录
│   ├── FileName.c               # 主程序（VEH 注册 + 链表枚举 + 触发异常）
│   ├── VehLianBiao.vcxproj      # VS 工程文件
│   ├── VehLianBiao.vcxproj.filters
│   └── VehLianBiao.vcxproj.user
├── x64/
│   └── Release/
│       ├── VehLianBiao.exe      # 已编译好的可执行文件（可选）
│       └── VehLianBiao.pdb
└── .gitignore                   # Git 忽略规则（编译产物等）
```

核心逻辑全部集中在 `VehLianBiao/FileName.c` 中，便于阅读和移植。

---

## 🔧 技术原理

### 1. VEH 链表与内部结构

项目中根据逆向结果还原了 `RTL_VECTORED_HANDLER_ENTRY` 的关键字段：

```c
typedef struct _RTL_VECTORED_HANDLER_ENTRY {
    LIST_ENTRY Link;          // 0x00  双向链表指针 (Flink/Blink)
    ULONG      Flags;         // 0x10  通常为 1
    ULONG      RefCount;      // 0x14  引用计数
    ULONG64    EncodedHandler;// 0x18  被 ProcessCookie 编码后的 handler 指针
} RTL_VECTORED_HANDLER_ENTRY, *PRTL_VECTORED_HANDLER_ENTRY;
```

同时通过 `NTDLL_VEH_LIST_RVA` 和 `ENTRY_STRIDE` 计算链表头位置：

```c
#define NTDLL_VEH_LIST_RVA 0x17A3C8
#define ENTRY_STRIDE       (3 * sizeof(void*))  // 每类链表占 3 个指针

static LIST_ENTRY* GetListHead(int listType) {
    BYTE* base = (BYTE*)g_NtdllBase;
    return (LIST_ENTRY*)(base + NTDLL_VEH_LIST_RVA + listType * ENTRY_STRIDE);
}
```

其中：

- `listType = 0` → Vectored Exception Handlers (VEH)
- `listType = 1` → Vectored Continue Handlers (VCH)

### 2. ProcessCookie 与编码/解码

通过 `NtQueryInformationProcess(ProcessCookie = 36)` 取得进程的 `ProcessCookie`，用来对 handler 指针进行编码/解码：

```c
static ULONG64 Rotl64(ULONG64 value, ULONG shift) {
    shift &= 63;
    return (value << shift) | (value >> (64 - shift));
}

static void DecodeHandler(PRTL_VECTORED_HANDLER_ENTRY entry, PVOID* decoded) {
    ULONG   rotate  = g_ProcessCookie & 0x3F;
    ULONG64 handler = Rotl64(entry->EncodedHandler, rotate) ^ g_ProcessCookie;
    *decoded = (PVOID)handler;
}
```

通过解码可以拿到真实的 handler 函数地址，并与我们注册的 `VehHead` / `VehTail` 做对比验证。

### 3. 链表枚举与异常验证

核心的枚举函数：

```c
static void EnumerateList(int listType, const char* name) {
    LIST_ENTRY* head = GetListHead(listType);
    LIST_ENTRY* cur  = head->Flink;

    printf("=== %s ===\n", name);

    if (!head) {
        printf("[!] list head NULL (offset mismatch?)\\n\\n");
        return;
    }

    if (cur == head) {
        printf("[*] %s list empty\\n\\n", name);
        return;
    }

    while (cur != head) {
        PRTL_VECTORED_HANDLER_ENTRY node =
            CONTAINING_RECORD(cur, RTL_VECTORED_HANDLER_ENTRY, Link);

        PVOID decoded = NULL;
        DecodeHandler(node, &decoded);

        printf("  - Node @ %p | Flags: 0x%08X | Handler: %p\\n",
               node, node->Flags, decoded);

        cur = cur->Flink;
    }
    printf("\\n");
}
```

程序还注册了两个测试 handler：

```c
LONG CALLBACK VehHead(EXCEPTION_POINTERS* info);
LONG CALLBACK VehTail(EXCEPTION_POINTERS* info);
```

随后通过访问非法地址手动触发一次 `0xC0000005` 访问异常，验证 VEH 被按顺序调用：

```c
__try {
    volatile int* bad = (int*)0x123;
    *bad = 1;
}
__except (EXCEPTION_EXECUTE_HANDLER) {
    printf("[*] SEH handled exception (code=0x%08X)\\n\\n", GetExceptionCode());
}
```

---

## 🚀 编译与运行

### 环境要求

- **操作系统**：Windows 10 / Windows 11（64 位）
- **开发工具**：Visual Studio 2019 / 2022
- **平台工具集**：v143
- **目标平台**：x64
- **依赖库**：`ntdll.lib`（工程中已通过 `#pragma comment(lib, "ntdll.lib")` 链接）

### 在 Visual Studio 中编译

1. 打开 `VehLianBiao.sln`；
2. 在工具栏选择：
   - 配置：`Release`
   - 平台：`x64`
3. 菜单栏选择 **Build → Build Solution**（生成解决方案）；
4. 编译成功后，输出的 `VehLianBiao.exe` 位于：
   - `x64/Release/VehLianBiao.exe`

### 运行

1. 在目标 Windows 环境中打开终端（cmd 或 PowerShell）；
2. 进入程序目录：

```cmd
cd path\to\VehLianBiao\x64\Release
VehLianBiao.exe
```

3. 典型输出内容包括：
   - 注册的 VEH 句柄地址；
   - `ntdll` 基址与 `ProcessCookie`；
   - 当前进程 VEH / VCH 链表节点信息（节点地址、标志位、解码后的 handler 地址）；
   - 触发异常时 `VehHead` / `VehTail` 的打印；
   - 最终由 SEH 捕获的异常代码。

---

## ⚠️ 注意事项

- **版本相关性**：`NTDLL_VEH_LIST_RVA` 和结构偏移依赖于当前系统的 `ntdll.dll` 版本，不同 Windows 版本可能需要调整偏移值；
- **只读 PoC**：本项目只做 **枚举 + 验证**，不尝试手动插入/篡改链表节点，以避免触发现代 `ntdll` 中的完整性保护和 `__fastfail`；
- **安全与合规**：请仅在你有权限的测试/实验环境中运行，严禁用于绕过实际产品中的安全机制。

---

## 🔍 关联分析文档

本项目与以下分析文章配套使用，可以结合阅读：

- `ntdll_VEH_链表内部实现分析.md`（位于你的分析文档仓库中）：详细介绍了
  - `RtlAddVectoredExceptionHandler` 内部调用的核心函数；
  - `ProcessCookie` 的来源及编码规则；
  - VEH / VCH 链表的全局数组布局与 SRW 锁；
  - 为什么在现代 Windows 上手动篡改链表会触发 fastfail。

---

## 🤝 贡献与反馈

- 欢迎在 GitHub 仓库中提交 Issue / Pull Request：[VEHListBrowsing](https://github.com/250wuyifan/VEHListBrowsing)
- 也欢迎在安全研究博客或报告中引用本项目作为 VEH 链表内部实现分析的 PoC 示例。

---

## 📄 许可证

本项目仅用于安全研究和教育目的。请遵守相关法律法规，不得将本项目或其衍生成果用于任何非法用途。由本项目引发的一切后果由使用者自行承担。


