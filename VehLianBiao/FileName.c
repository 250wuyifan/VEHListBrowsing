#include <windows.h>
#include <winternl.h>
#include <stdio.h>

#pragma comment(lib, "ntdll.lib")

#define NTDLL_VEH_LIST_RVA 0x17A3C8             // off_18017A3C8
#define ENTRY_STRIDE       (3 * sizeof(void*))  // 每类链表占 3 个指针
#define LIST_TYPE_VEH      0                    // 异常
#define LIST_TYPE_VCH      1                    // Continue

typedef LONG(NTAPI* pNtQueryInformationProcess)(
    HANDLE,
    PROCESSINFOCLASS,
    PVOID,
    ULONG,
    PULONG
    );

typedef struct _RTL_VECTORED_HANDLER_ENTRY {
    LIST_ENTRY Link;          // 0x00
    ULONG Flags;              // 0x10
    ULONG RefCount;           // 0x14
    ULONG64 EncodedHandler;   // 0x18
} RTL_VECTORED_HANDLER_ENTRY, * PRTL_VECTORED_HANDLER_ENTRY;

static PVOID g_NtdllBase = NULL;
static ULONG g_ProcessCookie = 0;

/* 旋转宏 */
static ULONG64 Rotl64(ULONG64 value, ULONG shift) {
    shift &= 63;
    return (value << shift) | (value >> (64 - shift));
}

static void DecodeHandler(PRTL_VECTORED_HANDLER_ENTRY entry, PVOID* decoded) {
    ULONG rotate = g_ProcessCookie & 0x3F;
    ULONG64 handler = Rotl64(entry->EncodedHandler, rotate) ^ g_ProcessCookie;
    *decoded = (PVOID)handler;
}

static LIST_ENTRY* GetListHead(int listType) {
    BYTE* base = (BYTE*)g_NtdllBase;
    return (LIST_ENTRY*)(base + NTDLL_VEH_LIST_RVA + listType * ENTRY_STRIDE);
}

static void EnumerateList(int listType, const char* name) {
    LIST_ENTRY* head = GetListHead(listType);
    LIST_ENTRY* cur = head->Flink;

    printf("=== %s ===\n", name);

    if (!head) {
        printf("[!] list head NULL（偏移不匹配？）\n\n");
        return;
    }

    if (cur == head) {
        printf("[*] %s list empty\n\n", name);
        return;
    }

    while (cur != head) {
        PRTL_VECTORED_HANDLER_ENTRY node =
            CONTAINING_RECORD(cur, RTL_VECTORED_HANDLER_ENTRY, Link);

        PVOID decoded = NULL;
        DecodeHandler(node, &decoded);

        printf("  - Node @ %p | Flags: 0x%08X | Handler: %p\n",
            node, node->Flags, decoded);

        cur = cur->Flink;
    }
    printf("\n");
}

/* 测试用的 handler */
LONG CALLBACK VehHead(EXCEPTION_POINTERS* info) {
    printf("[VEH-HEAD] code=0x%08X, RIP=%p\n",
        info->ExceptionRecord->ExceptionCode,
        info->ContextRecord->Rip);
    return EXCEPTION_CONTINUE_SEARCH;
}

LONG CALLBACK VehTail(EXCEPTION_POINTERS* info) {
    printf("[VEH-TAIL] code=0x%08X, RIP=%p\n",
        info->ExceptionRecord->ExceptionCode,
        info->ContextRecord->Rip);
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(void) {
    /* 注册两个 handler，保证链表里有内容 */
    PVOID hHead = AddVectoredExceptionHandler(TRUE, VehHead);
    PVOID hTail = AddVectoredExceptionHandler(FALSE, VehTail);
    if (!hHead || !hTail) {
        printf("[-] Failed to register VEH (GLE=%lu)\n", GetLastError());
        return 1;
    }
    printf("[+] Registered handlers: %p %p\n", hHead, hTail);

    /* 取得 ntdll 基址和 cookie */
    g_NtdllBase = GetModuleHandleW(L"ntdll.dll");
    if (!g_NtdllBase) {
        printf("[-] GetModuleHandleW(ntdll) failed (%lu)\n", GetLastError());
        return 1;
    }

    pNtQueryInformationProcess NtQueryInformationProcess =
        (pNtQueryInformationProcess)GetProcAddress(
            (HMODULE)g_NtdllBase, "NtQueryInformationProcess");
    if (!NtQueryInformationProcess) {
        printf("[-] NtQueryInformationProcess missing\n");
        return 1;
    }

    NTSTATUS status = NtQueryInformationProcess(
        GetCurrentProcess(),
        (PROCESSINFOCLASS)36,  // ProcessCookie
        &g_ProcessCookie,
        sizeof(g_ProcessCookie),
        NULL);
    if (status < 0) {
        printf("[-] NtQueryInformationProcess(ProcessCookie) failed: 0x%08X\n", status);
        return 1;
    }

    printf("[+] ntdll base: %p | ProcessCookie: 0x%08X\n\n",
        g_NtdllBase, g_ProcessCookie);

    EnumerateList(LIST_TYPE_VEH, "Vectored Exception Handlers");
    EnumerateList(LIST_TYPE_VCH, "Vectored Continue Handlers");

    printf("[*] Triggering access violation to see handlers fire...\n\n");
    __try {
        volatile int* bad = (int*)0x123;
        *bad = 1;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("[*] SEH handled exception (code=0x%08X)\n\n", GetExceptionCode());
    }

    printf("[*] Press Enter to exit...\n");
    getchar();

    RemoveVectoredExceptionHandler(hHead);
    RemoveVectoredExceptionHandler(hTail);
    printf("[+] Handlers removed, exiting.\n");
    return 0;
}