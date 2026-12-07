#include "exports.inc"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static LPVOID AllocTrampolineAbove(BYTE* pBase, LPVOID pTargetFunc)
{
    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)pBase;
    PIMAGE_NT_HEADERS pNt  = (PIMAGE_NT_HEADERS)(pBase + pDos->e_lfanew);
    DWORD sizeOfImage      = pNt->OptionalHeader.SizeOfImage;

    ULONG_PTR searchAddr = ((ULONG_PTR)pBase + sizeOfImage + 0xFFFF) & ~0xFFFFULL;
    const ULONG_PTR maxAddr = 0x7FFE0000;

    BYTE* pTrampoline = NULL;
    while (searchAddr < maxAddr)
    {
        pTrampoline = (BYTE*)VirtualAlloc((LPVOID)searchAddr, 16, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (pTrampoline != NULL) break;
        searchAddr += 0x10000;
    }

    if (pTrampoline == NULL)
    {
        pTrampoline = (BYTE*)VirtualAlloc(NULL, 16, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (pTrampoline == NULL || pTrampoline <= pBase)
        {
            if (pTrampoline) VirtualFree(pTrampoline, 0, MEM_RELEASE);
            return NULL;
        }
    }

    pTrampoline[0] = 0xB8;
    *(DWORD*)(pTrampoline + 1) = (DWORD)(ULONG_PTR)pTargetFunc;
    pTrampoline[5] = 0xFF;
    pTrampoline[6] = 0xE0;

    FlushInstructionCache(GetCurrentProcess(), pTrampoline, 16);
    DWORD oldProt = 0;
    VirtualProtect(pTrampoline, 16, PAGE_EXECUTE_READ, &oldProt);

    return pTrampoline;
}

static bool NeedPatchApi(const char* name)
{
    static const char* kTargetApis[] = {
        "FindResourceA",
        "FindResourceW",
        "FindResourceExA",
        "FindResourceExW",
        "LoadResource",
        "LockResource",
        "SizeofResource",
        "FreeResource",
        "GetProcAddress",
        "LoadLibraryA",
        "LoadLibraryW",
        "LoadLibraryExA",
        "LoadLibraryExW",
        "VirtualAlloc",
        "VirtualProtect",
        "VirtualFree",
        "CreateFileA",
        "CreateFileW",
        "ReadFile",
        "CloseHandle",
        "GetModuleHandleA",
        "GetModuleHandleW"
    };

    for (int i = 0; i < (int)(sizeof(kTargetApis) / sizeof(kTargetApis[0])); ++i)
    {
        if (lstrcmpA(name, kTargetApis[i]) == 0)
            return true;
    }
    return false;
}

static void PatchKernel32ForwardedApis()
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return;

    BYTE* pBase = (BYTE*)hK32;
    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)pBase;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return;

    PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)(pBase + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return;

    IMAGE_DATA_DIRECTORY expDirInfo = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDirInfo.VirtualAddress == 0 || expDirInfo.Size == 0) return;

    DWORD expRva  = expDirInfo.VirtualAddress;
    DWORD expSize = expDirInfo.Size;

    PIMAGE_EXPORT_DIRECTORY pExpDir = (PIMAGE_EXPORT_DIRECTORY)(pBase + expRva);
    DWORD* pFunctions = (DWORD*)(pBase + pExpDir->AddressOfFunctions);
    DWORD* pNames     = (DWORD*)(pBase + pExpDir->AddressOfNames);
    WORD*  pOrdinals  = (WORD*)(pBase + pExpDir->AddressOfNameOrdinals);

    for (DWORD i = 0; i < pExpDir->NumberOfNames; ++i)
    {
        const char* funcName = (const char*)(pBase + pNames[i]);
        if (!NeedPatchApi(funcName)) continue;

        WORD ordIndex = pOrdinals[i];
        DWORD funcRva = pFunctions[ordIndex];

        // Only patch if it is a Forwarded Export string inside export directory
        if (funcRva >= expRva && funcRva < (expRva + expSize))
        {
            FARPROC pRealFunc = GetProcAddress(hK32, funcName);
            if (pRealFunc != NULL)
            {
                LPVOID pTrampoline = AllocTrampolineAbove(pBase, (LPVOID)pRealFunc);
                if (pTrampoline != NULL)
                {
                    DWORD newRva = (DWORD)((BYTE*)pTrampoline - pBase);
                    DWORD oldProtect = 0;
                    if (VirtualProtect(&pFunctions[ordIndex], sizeof(DWORD), PAGE_READWRITE, &oldProtect))
                    {
                        pFunctions[ordIndex] = newRva;
                        VirtualProtect(&pFunctions[ordIndex], sizeof(DWORD), oldProtect, &oldProtect);
                    }
                }
            }
        }
    }
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    if (fdwReason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hinstDLL);
        PatchKernel32ForwardedApis();
    }
    return TRUE;
}
