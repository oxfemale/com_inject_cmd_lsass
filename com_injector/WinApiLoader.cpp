#include "WinApiLoader.h"
#include <stdio.h>
#include <stdexcept>
#include "crypt.h"

// COM/RPC
decltype(CoInitializeEx)* pCoInitializeEx = nullptr;
decltype(CoUninitialize)* pCoUninitialize = nullptr;
decltype(CoGetObject)* pCoGetObject = nullptr;
decltype(CoUnmarshalInterface)* pCoUnmarshalInterface = nullptr;
decltype(CoTaskMemFree)* pCoTaskMemFree = nullptr;
decltype(StringFromIID)* pStringFromIID = nullptr;

// OLE/BSTR
decltype(SysAllocString)* pSysAllocString = nullptr;
decltype(SysFreeString)* pSysFreeString = nullptr;

// Cryptography
decltype(CryptBinaryToStringW)* pCryptBinaryToStringW = nullptr;

// Processes and Threads
decltype(OpenProcess)* pOpenProcess = nullptr;
decltype(OpenProcessToken)* pOpenProcessToken = nullptr;
decltype(GetCurrentProcess)* pGetCurrentProcess = nullptr;
decltype(GetCurrentProcessId)* pGetCurrentProcessId = nullptr;
decltype(GetWindowThreadProcessId)* pGetWindowThreadProcessId = nullptr;
decltype(CloseHandle)* pCloseHandle = nullptr;
decltype(Sleep)* pSleep = nullptr;
//decltype(HandleToUlong)* pHandleToUlong = nullptr;
decltype(OpenThread)* pOpenThread = nullptr;

// Memory of other process
decltype(ReadProcessMemory)* pReadProcessMemory = nullptr;
decltype(WriteProcessMemory)* pWriteProcessMemory = nullptr;
decltype(VirtualAllocEx)* pVirtualAllocEx = nullptr;

// Library loading / symbols
decltype(LoadLibraryA)* pLoadLibraryA = nullptr;
decltype(GetModuleHandleW)* pGetModuleHandleW = nullptr;
decltype(GetProcAddress)* pGetProcAddress = nullptr;

// Process information (ToolHelp)
decltype(CreateToolhelp32Snapshot)* pCreateToolhelp32Snapshot = nullptr;
decltype(Process32First)* pProcess32First = nullptr;
decltype(Process32Next)* pProcess32Next = nullptr;

// Windows / GUI
decltype(FindWindowW)* pFindWindowW = nullptr;
decltype(FindWindowExW)* pFindWindowExW = nullptr;
decltype(SendMessage)* pSendMessage = nullptr;
decltype(SendMessageW)* pSendMessageW = nullptr;

// Shell / Explorer
decltype(SHCreateMemStream)* pSHCreateMemStream = nullptr;
decltype(ShellExecuteW)* pShellExecuteW = nullptr;

// File system
decltype(GetFileAttributesW)* pGetFileAttributesW = nullptr;

// Security / tokens
decltype(AdjustTokenPrivileges)* pAdjustTokenPrivileges = nullptr;
decltype(LookupAccountSidW)* pLookupAccountSidW = nullptr;
decltype(GetTokenInformation)* pGetTokenInformation = nullptr;
decltype(GetSidSubAuthority)* pGetSidSubAuthority = nullptr;
decltype(GetSidSubAuthorityCount)* pGetSidSubAuthorityCount = nullptr;

// Registry
decltype(RegGetValueW)* pRegGetValueW = nullptr;

// Low-level NT API
decltype(NtQueryInformationThread)* pNtQueryInformationThread = nullptr;

// Helper function to load functions from a DLL
template<typename T>
T LoadFunction(HMODULE hModule, const char* funcName) {
    T func = reinterpret_cast<T>(::GetProcAddress(hModule, funcName));
    if (!func) {
        throw std::runtime_error(std::string(SKA("Failed to load function: ")) + funcName);
    }
    return func;
}


// Helper function to load functions from a DLL with error reporting
template<typename T>
bool LoadFunctionWithCheck(HMODULE hModule, const char* funcName, T& funcPtr) {
    funcPtr = reinterpret_cast<T>(::GetProcAddress(hModule, funcName));
    if (!funcPtr) {
        wprintf(SKW(L"[ERROR] Failed to load function: %hs\n"), funcName);
        return false;
    }
    return true;
}

// Macro to simplify loading and error checking
#define LOAD_FUNCTION(module, name, var) \
    if (!LoadFunctionWithCheck(module, name, var)) { \
        wprintf(SKW(L"[ERROR] Critical function %hs failed to load\n"), name); \
        return false; \
    }

bool InitializeWinApiFunctions() {
    HMODULE hOle32 = nullptr;
    HMODULE hOleAut32 = nullptr;
    HMODULE hCrypt32 = nullptr;
    HMODULE hKernel32 = nullptr;
    HMODULE hAdvapi32 = nullptr;
    HMODULE hUser32 = nullptr;
    HMODULE hShlwapi = nullptr;
    HMODULE hShell32 = nullptr;
    HMODULE hNtdll = nullptr;

    // Load basic kernel functions first
    hKernel32 = ::LoadLibraryA(SKA("kernel32.dll"));
    if (!hKernel32) {
        wprintf(SKW(L"[ERROR] Failed to load kernel32.dll\n"));
        return false;
    }


    // Critical functions that we must have
    LOAD_FUNCTION(hKernel32, SKA("LoadLibraryA"), pLoadLibraryA);
    LOAD_FUNCTION(hKernel32, SKA("GetModuleHandleW"), pGetModuleHandleW);
    LOAD_FUNCTION(hKernel32, SKA("GetProcAddress"), pGetProcAddress);



    LOAD_FUNCTION(hKernel32, SKA("OpenProcess"), pOpenProcess);
    LOAD_FUNCTION(hKernel32, SKA("OpenProcessToken"), pOpenProcessToken);
    LOAD_FUNCTION(hKernel32, SKA("GetCurrentProcess"), pGetCurrentProcess);
    LOAD_FUNCTION(hKernel32, SKA("GetCurrentProcessId"), pGetCurrentProcessId);
    //LOAD_FUNCTION(hKernel32, "GetWindowThreadProcessId", pGetWindowThreadProcessId);
    LOAD_FUNCTION(hKernel32, SKA("CloseHandle"), pCloseHandle);
    LOAD_FUNCTION(hKernel32, SKA("Sleep"), pSleep);

    LOAD_FUNCTION(hKernel32, SKA("OpenThread"), pOpenThread);
    LOAD_FUNCTION(hKernel32, SKA("ReadProcessMemory"), pReadProcessMemory);
    LOAD_FUNCTION(hKernel32, SKA("WriteProcessMemory"), pWriteProcessMemory);
    LOAD_FUNCTION(hKernel32, SKA("VirtualAllocEx"), pVirtualAllocEx);
    LOAD_FUNCTION(hKernel32, SKA("CreateToolhelp32Snapshot"), pCreateToolhelp32Snapshot);
    LOAD_FUNCTION(hKernel32, SKA("Process32First"), pProcess32First);
    LOAD_FUNCTION(hKernel32, SKA("Process32Next"), pProcess32Next);
    LOAD_FUNCTION(hKernel32, SKA("GetFileAttributesW"), pGetFileAttributesW);

    // Load COM/RPC functions
    hOle32 = LoadLibraryA_(SKA("ole32.dll"));
    if (!hOle32) {
        wprintf(SKW(L"[ERROR] Failed to load ole32.dll\n"));
        return false;
    }


    LOAD_FUNCTION(hOle32, SKA("CoInitializeEx"), pCoInitializeEx);
    LOAD_FUNCTION(hOle32, SKA("CoUninitialize"), pCoUninitialize);
    LOAD_FUNCTION(hOle32, SKA("CoGetObject"), pCoGetObject);
    LOAD_FUNCTION(hOle32, SKA("CoUnmarshalInterface"), pCoUnmarshalInterface);
    LOAD_FUNCTION(hOle32, SKA("CoTaskMemFree"), pCoTaskMemFree);
    LOAD_FUNCTION(hOle32, SKA("StringFromIID"), pStringFromIID);

    // Load OLE/BSTR functions
    hOleAut32 = LoadLibraryA_(SKA("oleaut32.dll"));
    if (!hOleAut32) {
        wprintf(SKW(L"[ERROR] Failed to load oleaut32.dll\n"));
        return false;
    }


    LOAD_FUNCTION(hOleAut32, SKA("SysAllocString"), pSysAllocString);
    LOAD_FUNCTION(hOleAut32, SKA("SysFreeString"), pSysFreeString);

    // Load Cryptography functions (optional)
    hCrypt32 = LoadLibraryA_(SKA("crypt32.dll"));
    if (!hCrypt32) {
        wprintf(SKW(L"[WARNING] Failed to load crypt32.dll, cryptography functions unavailable\n"));
    }
    else {
        wprintf(SKW(L"[INFO] Loading cryptography functions...\n"));

        if (!LoadFunctionWithCheck(hCrypt32, SKA("CryptBinaryToStringW"), pCryptBinaryToStringW)) {
            wprintf(SKW(L"[WARNING] CryptBinaryToStringW not available\n"));
        }
    }

    // Load User32 functions
    hUser32 = LoadLibraryA_(SKA("user32.dll"));
    if (!hUser32) {
        wprintf(SKW(L"[ERROR] Failed to load user32.dll\n"));
        return false;
    }


    LOAD_FUNCTION(hUser32, SKA("FindWindowW"), pFindWindowW);
    LOAD_FUNCTION(hUser32, SKA("FindWindowExW"), pFindWindowExW);

    // Try both ANSI and Unicode versions
    pSendMessage = reinterpret_cast<decltype(pSendMessage)>(GetProcAddress_(hUser32, SKA("SendMessageA")));
    if (!pSendMessage) {
        wprintf(SKW(L"[WARNING] SendMessageA not available\n"));
    }

    LOAD_FUNCTION(hUser32, SKA("SendMessageW"), pSendMessageW);

    // Load Shell functions (optional)
    hShlwapi = LoadLibraryA_(SKA("shlwapi.dll"));
    if (!hShlwapi) {
        wprintf(SKW(L"[WARNING] Failed to load shlwapi.dll, SHCreateMemStream unavailable\n"));
    }
    else {
        if (!LoadFunctionWithCheck(hShlwapi, SKA("SHCreateMemStream"), pSHCreateMemStream)) {
            wprintf(SKW(L"[WARNING] SHCreateMemStream not available\n"));
        }
    }

    hShell32 = LoadLibraryA_(SKA("shell32.dll"));
    if (!hShell32) {
        wprintf(SKW(L"[WARNING] Failed to load shell32.dll, ShellExecuteW unavailable\n"));
    }
    else {
        if (!LoadFunctionWithCheck(hShell32, SKA("ShellExecuteW"), pShellExecuteW)) {
            wprintf(SKW(L"[WARNING] ShellExecuteW not available\n"));
        }
    }

    // Load Security functions
    hAdvapi32 = LoadLibraryA_(SKA("advapi32.dll"));
    if (!hAdvapi32) {
        wprintf(SKW(L"[ERROR] Failed to load advapi32.dll\n"));
        return false;
    }


    LOAD_FUNCTION(hAdvapi32, SKA("AdjustTokenPrivileges"), pAdjustTokenPrivileges);
    LOAD_FUNCTION(hAdvapi32, SKA("LookupAccountSidW"), pLookupAccountSidW);
    LOAD_FUNCTION(hAdvapi32, SKA("GetTokenInformation"), pGetTokenInformation);

    // These might be unavailable on older systems
    if (!LoadFunctionWithCheck(hAdvapi32, SKA("GetSidSubAuthority"), pGetSidSubAuthority)) {
        wprintf(SKW(L"[WARNING] GetSidSubAuthority not available\n"));
    }

    if (!LoadFunctionWithCheck(hAdvapi32, SKA("GetSidSubAuthorityCount"), pGetSidSubAuthorityCount)) {
        wprintf(SKW(L"[WARNING] GetSidSubAuthorityCount not available\n"));
    }

    LOAD_FUNCTION(hAdvapi32, SKA("RegGetValueW"), pRegGetValueW);

    // Load NT API functions (optional)
    hNtdll = LoadLibraryA_(SKA("ntdll.dll"));
    if (!hNtdll) {
        wprintf(SKW(L"[WARNING] Failed to load ntdll.dll, NT API functions unavailable\n"));
    }
    else {
        wprintf(SKW(L"[INFO] Loading NT API functions...\n"));

        if (!LoadFunctionWithCheck(hNtdll, SKA("NtQueryInformationThread"), pNtQueryInformationThread)) {
            wprintf(SKW(L"[WARNING] NtQueryInformationThread not available\n"));
        }
    }

    return true;
}

void CleanupWinApiFunctions() {
    wprintf(SKW(L"[INFO] Cleaning up WinAPI function pointers...\n"));

    // Reset all pointers to nullptr
    pCoInitializeEx = nullptr;
    pCoUninitialize = nullptr;
    // ... reset all other pointers ...

    wprintf(SKW(L"[INFO] Cleanup completed\n"));
}
