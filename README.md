# com_inject_cmd_lsass

Process Injection PoC using COM `IRundown::DoCallback` to run `cmd.exe` from `lsass.exe` or other target processes.

![com_injector](example.png)

## Overview

This repository contains a Proof‑of‑Concept implementation that demonstrates a COM‑based technique (`IRundown::DoCallback`) to execute code inside a remote process for research and defensive testing. The code is written in C++ (C++14). Use only in isolated lab environments with explicit authorization.

Primary components:
- `com_injector` — main tool that locates a target process, marshals a COM object reference and triggers `IRundown::DoCallback` to execute either a DLL or position‑independent code (PIC / shellcode) inside the target process.
- `Shellcode` / `pipe_cmd_server` / `pipe_cmd_client` — example PIC payload (`cps.bin`) and paired named‑pipe server (`cps.exe`) and client (`cpc.exe`) which the injected payload can start to provide an interactive command shell.

---

## Repository layout

- `com_injector/` — main PoC source: `com_injector.cpp`, `com_injector.h`, helpers and WinAPI loader.
- `pipe_cmd_server/` — named‑pipe server implementation (example binary `cps.exe`).
- `pipe_cmd_client/` — named‑pipe client implementation (example binary `cpc.exe`).
- `Shellcode/` — example PIC builders (e.g., `cps.bin`) and small helpers.
- `README.md` — this file.

---

## `com_injector` — detailed usage and parameters

Purpose
- Demonstrate how to locate COM rundown entries in a remote process and call `IRundown::DoCallback` to cause execution at a remote function pointer.

Capabilities
- Resolve target by PID or process name.
- List IRundown (IPID) entries found in a target process.
- Inject a DLL into a target (example via `EM_GETHANDLE` + `LoadLibraryW` pattern).
- Inject PIC/shellcode into a target process memory and execute it via `DoCallback`.
- Optionally use OBJREF/`CoGetObject()` binding or `CoUnmarshalInterface()`.

Command‑line usage
- Syntax:
  - `com_injector.exe <PID | ProcessName> [options]`

- Options:
  - `-l` : List interfaces (IRundown IPID entries) across processes or for the specified PID.
  - `-v` : Verbose listing with `-l` (show all interfaces, not only IRundown).
  - `-m` : Use `CoGetObject()` (OBJREF) instead of `CoUnmarshalInterface()` for binding.
  - `-d <path>` : Inject a DLL. Example uses Notepad + `EM_GETHANDLE` to place DLL path into remote process then `LoadLibraryW` via `DoCallback`.
  - `-s <path>` : Inject PIC / shellcode (raw bytes) into the target and execute via `DoCallback`.

Examples
- List IPID entries:
  - `com_injector.exe -l`
- List IPID entries verbose:
  - `com_injector.exe -l -v`
- Inject PIC into target PID `902`:
  - `com_injector.exe 902 -s C:\temp\cps.bin`
- Inject DLL into Notepad (tool automates Notepad spawn and EM_GETHANDLE):
  - `com_injector.exe notepad.exe -d C:\path\to\payload.dll`

Implementation notes
- `inject_pic` reads `cps.bin`, opens target process (prefers COM-based open, falls back to `OpenProcess()`), calls `VirtualAllocEx`, `WriteProcessMemory`, then `IRundown::DoCallback`.
- `inject_dll` uses `EM_GETHANDLE` to let the target populate a memory region with the DLL path and then calls `LoadLibraryW` via `DoCallback`.

Warnings
- These operations write into and execute code in other processes. Use only with explicit authorization in isolated lab VMs. This is dangerous and likely detected as malicious.

---

## Pipe server (`cps.exe`) — description and behavior

Purpose
- Example payload that, when executed inside a privileged process (after injection), exposes a secure, encrypted interactive `cmd.exe` shell accessible by the paired client.

Source
- Implemented in `pipe_cmd_server/command_pipe_server.cpp`. Example binary: `cps.exe`.

Pipe name
- The server listens on fixed pipe:
  - `\\.\pipe\SecureReverseShellPipe`

Server workflow
1. Initialize dynamic WinAPI pointers and crypto utilities.
2. Loop: create `CreateNamedPipeW()` instances and `ConnectNamedPipe()` for `\\.\pipe\SecureReverseShellPipe`.
3. On client connect:
   - Generate session keys: 32‑byte encryption key, 32‑byte HMAC key, 16‑byte IV (total 80 bytes).
   - Send the 80‑byte key block (cleartext) to the client as key exchange.
   - Wait for client encrypted ACK (e.g., `"ACK"`) and validate.
   - Start `cmd.exe` with stdin/stdout redirected to pipes; relay encrypted I/O between shell and client.
4. Support multiple clients concurrently (each client gets its own `cmd.exe` instance).
5. Monitor for a kill file `killpipenow` in multiple temp paths — if found, delete and exit.

Key exchange and crypto
- Server sends 80 bytes: `[encryptionKey (32)] [hmacKey (32)] [iv (16)]`.
- After successful key exchange, subsequent messages are encrypted+authenticated via repository crypto helpers (`CryptoUtils` / `crypt.*`).

Kill / stop mechanism
- The server detects a file named `killpipenow` in:
  - User temp `%TEMP%`
  - System temp locations such as `%SystemRoot%\Temp\killpipenow` and service profile temps.
- When found, server removes the file and terminates immediately.
- Example to stop server from remote shell (if server has filesystem access): `echo 1>%TEMP%\killpipenow`

Startup / parameters
- The example server does not take CLI args; run `cps.exe`.
- For lab convenience (not recommended on production), you may copy the binary to a known path:
  - `copy cps.exe %SystemRoot%\system32\cps.exe` (use only in disposable VMs).

Logging / console
- Server writes status messages to stdout (connections, key exchange, client sessions, kill-file activity).

---

## Pipe client (`cpc.exe`) — description and parameters

Purpose
- Connects to `\\.\pipe\SecureReverseShellPipe`, receives keys, establishes secure session and provides interactive console forwarding keystrokes and printing decrypted shell output.

Source
- Implemented in `pipe_cmd_client/command_pipe_client.cpp`. Example binary: `cpc.exe`.

Client workflow
1. Connect to `\\.\pipe\SecureReverseShellPipe` (retries while server busy).
2. Receive 80‑byte key block and split into encryptionKey (32), hmacKey (32), iv (16).
3. Send encrypted ACK (`"ACK"`) to confirm key exchange.
4. Enter interactive loop:
   - Capture keystrokes and send as encrypted bytes to server (single byte per keystroke for responsiveness).
   - Read encrypted server output, decrypt and print to console (converts OEM CP→UTF‑8 for display).
   - Handle Ctrl+C (sends 0x03) and special exit keywords.

Exit / kill
- To exit client: type `exitpipenow` or `quitpipenow`.
- To request server termination (create kill file on server side): `echo 1>%TEMP%\killpipenow` (must be executed in server filesystem context).

Startup / parameters
- Example client has no CLI options; run `cpc.exe`.

Console notes
- Client sets console CP to UTF‑8 for correct rendering and converts OEM output to UTF‑8.

---

## Example lab workflow

1. Build solution in Visual Studio 2022 (ensure C++14).
2. Build `cps.bin` (example shellcode builder present in `Shellcode/`).
3. (Optional) copy server binary for convenience:
   - `copy cps.exe %SystemRoot%\system32\cps.exe` — use only in disposable lab VMs.
4. Inject `cps.bin` into privileged target (example PID `902`):
   - `com_injector.exe 902 -s C:\temp\cps.bin`
   - If injection succeeds, the pipe server will start in the target process.
5. On operator machine / session run:
   - `cpc.exe`
6. After key exchange you will have an interactive `cmd.exe` shell.
7. To terminate server from server side create kill file:
   - `echo 1>%TEMP%\killpipenow`

---

## Build instructions (high level)

Prerequisites
- Windows 10+ development machine.
- Visual Studio 2022 with C++ Desktop Development workload.
- Windows SDK installed.

Steps
1. Open the top‑level solution in Visual Studio 2022.
2. Select platform and configuration in __Configuration Manager__ (e.g., x64 / __Release__).
3. Build: use __Build > Build Solution__.
4. Run tests or example clients via __Test Explorer__ or manually.

Notes
- Ensure C++ language standard set to C++14 in project properties.

---

## Security, ethics and legal

This code demonstrates techniques that can be misused. Use only in isolated, controlled laboratory environments and only against systems for which you have explicit authorization. Do not deploy or run on production or third‑party systems.

---

## Contributing

- Open issues for bugs or documentation improvements.
- Create focused PRs and include tests where applicable.
- Document the environment used for testing in PR descriptions.

---

## References

- Companion article: Process Injection via Component Object Model (COM) `IRundown::DoCallback` — https://www.mdsec.co.uk/2022/04/process-injection-via-component-object-model-com-irundowndocallback/