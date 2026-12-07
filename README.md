# Vista-ExtKernel-EAT-Shim (`msvcp60.dll`)

A lightweight, non-invasive 32-bit (x86) local Shim DLL designed to fix `0xC0000005` (Access Violation) crashes on **Windows Vista x64 with Extended Kernel** when running legacy 32-bit applications (such as older versions of Tencent QQ / `TSSafeEdit.dat`).

---

## 🔍 Root Cause

1. **Manual PE Export Table Parsing**: Certain legacy modules (e.g., `TSSafeEdit.dat`) bypass `GetProcAddress` and manually parse `kernel32.dll`'s Export Address Table (EAT), jumping directly to the Function RVA of APIs like `FindResourceA` and `LoadResource`.
2. **Forwarded Exports in Extended Kernel**: In the 32-bit `SysWOW64\kernel32.dll` of Vista Extended Kernel, these APIs are implemented as **Forwarded Exports** pointing to ASCII strings (e.g., `"kernelbase.FindResourceA"`), while the actual machine code resides in `kernel33.dll`. Jumping directly to an ASCII string triggers a DEP/Access Violation (`0xC0000005`).
3. **Non-Invasive In-Memory EAT Hot-Patch**:
   - Since `msvcp60.dll` is not locked by `KnownDLLs`, placing a local shim DLL in the application's directory intercepts loading cleanly without touching `SysWOW64` system files.
   - All original C/C++ symbols are losslessly forwarded to `msvcp60_orig.dll` via linker directives (`exports.inc`).
   - During `DLL_PROCESS_ATTACH`, the shim scans `kernel32.dll`'s in-memory EAT, allocates executable high-memory trampolines (`mov eax, real_addr; jmp eax`) above `kernel32.dll`'s base address (preventing unsigned RVA underflow), and hot-patches forwarded resource/system APIs to their real entry points.

---

## 🛠️ How to Build

### Prerequisites
- Windows SDK / Visual Studio Build Tools (**Desktop development with C++**)
- Original 32-bit `msvcp60.dll` from your target application directory (or `SysWOW64`)

### Build Steps
1. Copy the original 32-bit `msvcp60.dll` into this folder and rename it to **`msvcp60_orig.dll`**.
2. Open **x86 Native Tools Command Prompt for VS** from the Start Menu.
3. Navigate to this directory and run:
   ```bat
   build.bat
   ```
4. Once `msvcp60.dll` is generated, place **both** `msvcp60.dll` (the shim) and `msvcp60_orig.dll` (the renamed original) into your target application's folder (e.g., `L:\QQ\Bin\`).

---

## ⚠️ Disclaimer

This repository contains **only original source code and build scripts** for compatibility research and educational purposes. No proprietary Microsoft or third-party binaries are distributed.
