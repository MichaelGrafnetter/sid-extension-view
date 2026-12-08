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

MSTest covers valid and malformed SID encodings, the sample certificate, and the
formatter's Win32 errors, output buffers, and formatting options:

```powershell
dotnet test
```

Run the Pester installation, repair, and removal tests in an elevated shell on
a disposable Windows machine:

```powershell
Install-Module Pester -MinimumVersion 5.9.0 -Scope CurrentUser
$test = New-PesterContainer -Path Src/DSInternals.SidExtensionView.Installer.Tests/Installer.Tests.ps1 -Data @{
    MsiPath = (Resolve-Path 'Build/publish/DSInternals.SidExtensionView.Installer/debug/DSInternals-SidExtensionView-1.5.0-x64.msi').Path
    Architecture = 'x64'
}
Invoke-Pester -Container $test -CI
```

## Releases

Update `Version` in `Src/Directory.Build.props` and the three MSI product codes
in `Package.wxs`, then run the manual **Release** workflow. Select
`certificate_sign` to sign the DLLs and installers.
