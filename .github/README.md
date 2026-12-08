# DSInternals SID Extension View

[![Build](https://github.com/MichaelGrafnetter/sid-extension-view/actions/workflows/autobuild.yml/badge.svg)](https://github.com/MichaelGrafnetter/sid-extension-view/actions/workflows/autobuild.yml)
[![Release](https://img.shields.io/github/v/release/MichaelGrafnetter/sid-extension-view)](https://github.com/MichaelGrafnetter/sid-extension-view/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/MichaelGrafnetter/sid-extension-view/total)](https://github.com/MichaelGrafnetter/sid-extension-view/releases)
[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](../LICENSE.md)
[![Architecture](https://img.shields.io/badge/Architecture-x86%20%7C%20x64%20%7C%20ARM64-blue)](#installation)

Windows certificates can contain an Active Directory security identifier (SID),
but the certificate viewer normally shows the extension's OID and encoded bytes.
This small extension gives the field a readable name and displays its SID.
It does not change certificates, authentication, or trust decisions.

<p align="center">
  <a href="assets/sid-extension-before.png"><img src="assets/sid-extension-before.png" alt="Before: unrecognized extension and encoded bytes" width="40%"></a>
  <a href="assets/sid-extension-after.png"><img src="assets/sid-extension-after.png" alt="After: Active Directory Security Identifier and decoded SID" width="40%"></a>
</p>

## Installation

### Manual Download and Installation

Download the matching MSI from [Releases](https://github.com/MichaelGrafnetter/sid-extension-view/releases/latest)
and double-click it.

### Unattended installation

```cmd
msiexec.exe /i "DSInternals-SidExtensionView-<version>-x64.msi" /qn /norestart
```

Use `/qb` for a progress bar, or add `INSTALLROOT="D:\Applications\DSInternals SID Extension View"`
to choose a different directory.

## How it works

The native DLL decodes the [AD CS SID extension](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/e563cff8-1af6-4e6f-a655-7571ca482e71).
The MSI creates these values under `HKLM\SOFTWARE\Microsoft\Cryptography\OID`
in the matching 32-bit or 64-bit registry view:

| Registry subkey | Value | Purpose |
| --- | --- | --- |
| `EncodingType 0\CryptDllFindOIDInfo\1.3.6.1.4.1.311.25.2!6` | `Name` = `Active Directory Security Identifier` | Names the extension. The OID identifies it; `!6` selects the certificate-extension OID group. Existing names are preserved. |
| `EncodingType 1\CryptDllFormatObject\1.3.6.1.4.1.311.25.2` | `Dll` = installed DLL path; `FuncName` = `FormatSidExtension` | Registers the X.509 formatter used by the certificate viewer. |

See [CONTRIBUTING.md](CONTRIBUTING.md) to build or test the project.
