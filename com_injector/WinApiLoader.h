#pragma once

#include <windows.h>
#include <combaseapi.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <winternl.h>

// COM/RPC
extern decltype(CoInitializeEx)* pCoInitializeEx;
extern decltype(CoUninitialize)* pCoUninitialize;
extern decltype(CoGetObject)* pCoGetObject;
extern decltype(CoUnmarshalInterface)* pCoUnmarshalInterface;
extern decltype(CoTaskMemFree)* pCoTaskMemFree;
extern decltype(StringFromIID)* pStringFromIID;

// OLE/BSTR
extern decltype(SysAllocString)* pSysAllocString;
extern decltype(SysFreeString)* pSysFreeString;

// Cryptography
extern decltype(CryptBinaryToStringW)* pCryptBinaryToStringW;

// Processes and Threads
extern decltype(OpenProcess)* pOpenProcess;
extern decltype(OpenProcessToken)* pOpenProcessToken;
extern decltype(GetCurrentProcess)* pGetCurrentProcess;
extern decltype(GetCurrentProcessId)* pGetCurrentProcessId;
extern decltype(GetWindowThreadProcessId)* pGetWindowThreadProcessId;
extern decltype(CloseHandle)* pCloseHandle;
extern decltype(Sleep)* pSleep;
//extern decltype(HandleToUlong)* pHandleToUlong;
extern decltype(OpenThread)* pOpenThread;

// Memory of other process
extern decltype(ReadProcessMemory)* pReadProcessMemory;
extern decltype(WriteProcessMemory)* pWriteProcessMemory;
extern decltype(VirtualAllocEx)* pVirtualAllocEx;

// Library loading / symbols
extern decltype(LoadLibraryA)* pLoadLibraryA;
extern decltype(GetModuleHandleW)* pGetModuleHandleW;
extern decltype(GetProcAddress)* pGetProcAddress;

// Process information (ToolHelp)
extern decltype(CreateToolhelp32Snapshot)* pCreateToolhelp32Snapshot;
extern decltype(Process32First)* pProcess32First;
extern decltype(Process32Next)* pProcess32Next;

// Windows / GUI
extern decltype(FindWindowW)* pFindWindowW;
extern decltype(FindWindowExW)* pFindWindowExW;
extern decltype(SendMessage)* pSendMessage;
extern decltype(SendMessageW)* pSendMessageW;

// Shell / Explorer
extern decltype(SHCreateMemStream)* pSHCreateMemStream;
extern decltype(ShellExecuteW)* pShellExecuteW;

// File system
extern decltype(GetFileAttributesW)* pGetFileAttributesW;

// Security / tokens
extern decltype(AdjustTokenPrivileges)* pAdjustTokenPrivileges;
extern decltype(LookupAccountSidW)* pLookupAccountSidW;
extern decltype(GetTokenInformation)* pGetTokenInformation;
extern decltype(GetSidSubAuthority)* pGetSidSubAuthority;
extern decltype(GetSidSubAuthorityCount)* pGetSidSubAuthorityCount;

// Registry
extern decltype(RegGetValueW)* pRegGetValueW;

// Low-level NT API
extern decltype(NtQueryInformationThread)* pNtQueryInformationThread;

// Initialization function
bool InitializeWinApiFunctions();
void CleanupWinApiFunctions();

// Helper macros for easier usage
#define CoInitializeEx_           (*pCoInitializeEx)
#define CoUninitialize_          (*pCoUninitialize)
#define CoGetObject_             (*pCoGetObject)
#define CoUnmarshalInterface_    (*pCoUnmarshalInterface)
#define CoTaskMemFree_           (*pCoTaskMemFree)
#define StringFromIID_           (*pStringFromIID)
#define SysAllocString_          (*pSysAllocString)
#define SysFreeString_           (*pSysFreeString)
#define CryptBinaryToStringW_    (*pCryptBinaryToStringW)
#define OpenProcess_             (*pOpenProcess)
#define OpenProcessToken_        (*pOpenProcessToken)
#define GetCurrentProcess_       (*pGetCurrentProcess)
#define GetCurrentProcessId_     (*pGetCurrentProcessId)
#define GetWindowThreadProcessId_ (*pGetWindowThreadProcessId)
#define CloseHandle_             (*pCloseHandle)
#define Sleep_                   (*pSleep)
//#define HandleToUlong_           (*pHandleToUlong)
#define OpenThread_              (*pOpenThread)
#define ReadProcessMemory_       (*pReadProcessMemory)
#define WriteProcessMemory_      (*pWriteProcessMemory)
#define VirtualAllocEx_          (*pVirtualAllocEx)
#define LoadLibraryA_            (*pLoadLibraryA)
#define GetModuleHandleW_        (*pGetModuleHandleW)
#define GetProcAddress_          (*pGetProcAddress)
#define CreateToolhelp32Snapshot_ (*pCreateToolhelp32Snapshot)
#define Process32First_          (*pProcess32First)
#define Process32Next_           (*pProcess32Next)
#define FindWindowW_             (*pFindWindowW)
#define FindWindowExW_           (*pFindWindowExW)
#define SendMessage_             (*pSendMessage)
#define SendMessageW_            (*pSendMessageW)
#define SHCreateMemStream_       (*pSHCreateMemStream)
#define ShellExecuteW_           (*pShellExecuteW)
#define GetFileAttributesW_      (*pGetFileAttributesW)
#define AdjustTokenPrivileges_   (*pAdjustTokenPrivileges)
#define LookupAccountSidW_       (*pLookupAccountSidW)
#define GetTokenInformation_     (*pGetTokenInformation)
#define GetSidSubAuthority_      (*pGetSidSubAuthority)
#define GetSidSubAuthorityCount_ (*pGetSidSubAuthorityCount)
#define RegGetValueW_            (*pRegGetValueW)
#define NtQueryInformationThread_ (*pNtQueryInformationThread)
