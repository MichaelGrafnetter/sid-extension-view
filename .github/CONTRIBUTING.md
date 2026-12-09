# Contributing

Run the commands below from the repository root.

## Prerequisites

Building requires the .NET 10 SDK. Publishing the
[Native AOT DLL](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/#prerequisites)
also requires the C++ linker and Windows SDK from Visual Studio Build Tools.

```powershell
winget install --id Microsoft.DotNet.SDK.10
winget install --id Microsoft.VisualStudioCode
winget install --id Microsoft.VisualStudio.BuildTools --override "--passive --wait --config `"$PWD\.vsconfig`" --includeRecommended"
```

Install Pester for all users from an elevated PowerShell session:

```powershell
Install-Module Pester -MinimumVersion 5.9.0 -Scope AllUsers
```

Alternatively, install everything with one command:

```powershell
winget configure .\.config\configuration.winget
```

## Build

Build and publish from the repository root:

```powershell
dotnet build
dotnet publish
```

The x64 DLL and MSI are written to `Build/publish/DSInternals.SidExtensionView/<configuration>_win-x64` and
`Build/publish/DSInternals.SidExtensionView.Installer/<configuration>`. To create a Release MSI, run
`dotnet build --configuration Release` after publishing.

## Tests

Open [sample.cer](../Src/DSInternals.SidExtensionView.Tests/sample.cer) to view a
certificate containing the SID extension. In VS Code, select **Open sample
certificate** from Run and Debug or Tasks: Run Task.

MSTest covers SID decoding, formatting, and the callback's output buffers and
Win32 errors. It calls the managed export directly, so publishing is unnecessary:

```powershell
dotnet test
```

Pester checks the published DLL's export, output buffers, Win32 errors, and module
pinning. Run these tests in a fresh PowerShell session because the DLL remains
loaded until that process exits:

```powershell
dotnet publish
$test = New-PesterContainer -Path Src/DSInternals.SidExtensionView.Native.Tests/Native.Tests.ps1 -Data @{
    LibraryPath = (Resolve-Path 'Build/publish/DSInternals.SidExtensionView/release_win-x64/DSInternals.SidExtensionView.dll').Path
}
Invoke-Pester -Container $test -CI
```

Run the Pester installation, repair, and removal tests in an elevated shell on
a disposable Windows machine:

```powershell
$test = New-PesterContainer -Path Src/DSInternals.SidExtensionView.Installer.Tests/Installer.Tests.ps1 -Data @{
    MsiPath = (Resolve-Path 'Build/publish/DSInternals.SidExtensionView.Installer/debug/*-x64.msi').Path
    Architecture = 'x64'
}
Invoke-Pester -Container $test -CI
```

## Releases

Update `Version` in `Src/Directory.Build.props` and the three MSI product codes
in `Package.wxs`, then run the manual **Build and Release** workflow. Select
`certificate_sign` to sign the DLLs and installers.
