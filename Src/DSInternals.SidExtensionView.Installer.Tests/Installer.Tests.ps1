<#
.SYNOPSIS
Tests the SID Extension View MSI on a disposable Windows machine.
.DESCRIPTION
Checks package metadata, wizard text, files, Crypt32 registration, repair, and
uninstallation. The selected architecture must not already be installed.
Run through Pester using New-PesterContainer; the tests install and remove the
product and preserve any pre-existing SID-extension display name.
.PARAMETER MsiPath
Path to the MSI package under test.
.PARAMETER Architecture
Package architecture, which selects the installation path and registry view.
.OUTPUTS
None. Invoke-Pester reports the test results.
#>
#requires -Version 5.1
#requires -RunAsAdministrator
#requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.9.0' }
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$MsiPath,
    [ValidateSet('x86','x64','arm64')][string]$Architecture = 'x64'
)

BeforeAll {
    $ErrorActionPreference = 'Stop'
    # Open the package and registry view belonging to the requested architecture.
    $script:msi = (Resolve-Path -LiteralPath $MsiPath).Path
    # EncodingType 1 selects X.509 formatting; this OID identifies the AD SID extension.
    $script:registryPath = 'SOFTWARE\Microsoft\Cryptography\OID\EncodingType 1\CryptDllFormatObject\1.3.6.1.4.1.311.25.2'
    $view = if ($Architecture -eq 'x86') { [Microsoft.Win32.RegistryView]::Registry32 } else { [Microsoft.Win32.RegistryView]::Registry64 }
    $script:registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
    $programFiles = if ($Architecture -eq 'x86' -and ${env:ProgramFiles(x86)}) { ${env:ProgramFiles(x86)} } else { $env:ProgramFiles }
    $script:dll = "$programFiles\DSInternals SID Extension View\win-$Architecture\DSInternals.SidExtensionView.dll"
    $script:customRoot = Join-Path $TestDrive 'Custom installation root'
    $script:customDll = Join-Path $script:customRoot "win-$Architecture\DSInternals.SidExtensionView.dll"
    # Friendly-name lookup uses EncodingType 0; !6 selects the extension/attribute OID group.
    $script:unrelatedName = 'SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptDllFindOIDInfo\1.3.6.1.4.1.311.25.2!6'
    $script:ownershipPath = 'SOFTWARE\DSInternals\SID Extension View'
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.OpenDatabase($script:msi, 0)
    function Get-MsiProperty {
        <#
        .SYNOPSIS
        Reads one required property from the MSI opened by BeforeAll.
        .PARAMETER Name
        MSI property identifier, for example ProductVersion.
        .OUTPUTS
        System.String. The property's value.
        #>
        [CmdletBinding()]
        [OutputType([string])]
        param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z_][A-Za-z0-9_]*$')][string]$Name)

        $view = $database.OpenView("SELECT Value FROM Property WHERE Property='$Name'")
        try {
            $view.Execute() | Out-Null
            $record = $view.Fetch()
            if ($null -eq $record) { throw "MSI property '$Name' was not found." }
            return $record.StringData(1)
        } finally {
            $view.Close() | Out-Null
        }
    }
    $script:version = Get-MsiProperty 'ProductVersion'
    $script:uninstallPath = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\' + (Get-MsiProperty 'ProductCode')
    $systemFolder = if ($Architecture -eq 'x86' -and [Environment]::Is64BitOperatingSystem) { "$env:WINDIR\SysWOW64" } else { "$env:WINDIR\System32" }
    # A negative icon index names resource ID 3410 in the Windows certificate UI DLL.
    $script:expectedIcon = "$systemFolder\cryptui.dll,-3410"
    function Get-TestRegistryValues {
        <#
        .SYNOPSIS
        Reads the product values needed by the installer assertions.
        .PARAMETER Path
        Subkey path relative to HKLM in the selected architecture's registry view.
        .OUTPUTS
        System.Collections.Hashtable. The named values, or null if the key is absent.
        #>
        [CmdletBinding()]
        [OutputType([hashtable])]
        param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path)

        $key = $script:registry.OpenSubKey($Path)
        if ($null -eq $key) { return $null }
        try {
            return @{
                Dll = $key.GetValue('Dll')
                FuncName = $key.GetValue('FuncName')
                Name = $key.GetValue('Name')
                OwnsDisplayName = $key.GetValue('OwnsDisplayName')
                InstallRoot = $key.GetValue('InstallRoot')
                DisplayIcon = $key.GetValue('DisplayIcon')
                DisplayName = $key.GetValue('DisplayName')
                DisplayVersion = $key.GetValue('DisplayVersion')
            }
        } finally {
            $key.Dispose()
        }
    }
    # Save the unrelated friendly-name state before any installation changes it.
    $script:originalName = (Get-TestRegistryValues $script:unrelatedName).Name
    $script:originalOwnership = (Get-TestRegistryValues $script:ownershipPath).OwnsDisplayName
    if (Get-TestRegistryValues $script:registryPath) { throw 'Remove the existing formatter registration before running installer lifecycle tests.' }
    function Invoke-TestMsi {
        <#
        .SYNOPSIS
        Runs Windows Installer and fails the current test on an unsuccessful exit.
        .PARAMETER Arguments
        Complete msiexec arguments; callers must quote paths containing spaces.
        .OUTPUTS
        None. Throws when Windows Installer reports a failure.
        #>
        [CmdletBinding()]
        [OutputType([void])]
        param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$Arguments)

        $process = Start-Process msiexec.exe -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden
        # ERROR_SUCCESS (0) and ERROR_SUCCESS_REBOOT_REQUIRED (3010) both succeed.
        if ($process.ExitCode -notin 0,3010) { throw "Windows Installer returned $($process.ExitCode)." }
    }
}

Describe 'Machine-wide formatter MSI' {
    It 'has consistent release metadata and architecture-free wizard text' {
        (Split-Path $script:msi -Leaf) | Should -Be "DSInternals-SidExtensionView-$script:version-$Architecture.msi"
        Get-MsiProperty 'ProductName' | Should -Be "DSInternals SID Extension View ($Architecture)"
        Get-MsiProperty 'UI_PRODUCT_NAME' | Should -Be 'DSInternals SID Extension View'
        $summary = $database.SummaryInformation(0)
        # MSI summary property IDs: subject=3, author=4, and keywords=5.
        $summary.Property(3) | Should -Be "DSInternals SID Extension View ($Architecture)"
        $summary.Property(4) | Should -Be 'Michael Grafnetter'
        $summary.Property(5) | Should -Match 'Certificate'
        # ProductName includes the architecture for Installed Apps. Wizard text
        # must instead use UI_PRODUCT_NAME, which deliberately omits it.
        foreach ($sql in 'SELECT Title FROM Dialog', 'SELECT Text FROM Control', 'SELECT Message FROM Error') {
            $view = $database.OpenView($sql)
            $view.Execute() | Out-Null
            while ($row = $view.Fetch()) { $row.StringData(1) | Should -Not -Match '\[ProductName\]' }
            $view.Close() | Out-Null
        }
    }

    It 'contains the standard installation-directory wizard' {
        # Check the compiled dialog table; no interactive desktop automation is needed.
        foreach ($dialog in 'WelcomeDlg','LicenseAgreementDlg','InstallDirDlg','VerifyReadyDlg') {
            $query = $database.OpenView("SELECT Dialog FROM Dialog WHERE Dialog='$dialog'")
            $query.Execute() | Out-Null
            $query.Fetch() | Should -Not -BeNullOrEmpty
            $query.Close() | Out-Null
        }
        Get-MsiProperty 'WIXUI_INSTALLDIR' | Should -Be 'INSTALLROOT'
    }

    It 'installs the native DLL and its exact Crypt32 registration' {
        # Verify the installed files as well as MSI and native DLL version resources.
        Invoke-TestMsi @('/i', ('"{0}"' -f $script:msi), '/qn', '/norestart')
        $script:dll | Should -Exist
        $metadata = (Get-Item -LiteralPath $script:dll).VersionInfo
        $metadata.FileVersion | Should -Be "$script:version.0"
        $metadata.ProductVersion | Should -Be $script:version
        $metadata.FileDescription | Should -Be 'DSInternals Certificate UI SID Extension View'
        $metadata.CompanyName | Should -Be 'DSInternals'
        $entry = Get-TestRegistryValues $script:registryPath
        $entry.Dll | Should -Be $script:dll
        $entry.FuncName | Should -Be 'FormatSidExtension'
        (Get-TestRegistryValues $script:uninstallPath).DisplayIcon | Should -Be $script:expectedIcon
        (Get-TestRegistryValues $script:uninstallPath).DisplayName | Should -Be "DSInternals SID Extension View ($Architecture)"
        (Get-TestRegistryValues $script:uninstallPath).DisplayVersion | Should -Be $script:version
        $expectedName = if ($null -ne $script:originalName) { $script:originalName } else { 'Active Directory Security Identifier' }
        (Get-TestRegistryValues $script:unrelatedName).Name | Should -Be $expectedName
        if ($null -eq $script:originalName) {
            (Get-TestRegistryValues $script:ownershipPath).OwnsDisplayName | Should -Be 1
        }
    }

    It 'repairs a missing formatter DLL and Installed Apps icon' {
        # Delete only the product's exact file and icon value, then repair files
        # and per-machine registry data (MSI repair flags a and m).
        Remove-Item -LiteralPath $script:dll -Force
        $key = $script:registry.OpenSubKey($script:uninstallPath, $true)
        try { $key.DeleteValue('DisplayIcon') } finally { $key.Dispose() }
        Invoke-TestMsi @('/fam', ('"{0}"' -f $script:msi), '/qn', '/norestart')
        $script:dll | Should -Exist
        (Get-TestRegistryValues $script:registryPath).Dll | Should -Be $script:dll
        (Get-TestRegistryValues $script:uninstallPath).DisplayIcon | Should -Be $script:expectedIcon
        $expectedName = if ($null -ne $script:originalName) { $script:originalName } else { 'Active Directory Security Identifier' }
        (Get-TestRegistryValues $script:unrelatedName).Name | Should -Be $expectedName
    }

    It 'uninstalls its files and registration while preserving the OID display name' {
        # Only a name owned by this package may be removed; an existing name must survive.
        Invoke-TestMsi @('/x', ('"{0}"' -f $script:msi), '/qn', '/norestart')
        $script:dll | Should -Not -Exist
        Get-TestRegistryValues $script:registryPath | Should -BeNullOrEmpty
        (Get-TestRegistryValues $script:unrelatedName).Name | Should -Be $script:originalName
        (Get-TestRegistryValues $script:ownershipPath).OwnsDisplayName | Should -Be $script:originalOwnership
        (Get-TestRegistryValues $script:ownershipPath).InstallRoot | Should -BeNullOrEmpty
        Get-TestRegistryValues $script:uninstallPath | Should -BeNullOrEmpty
    }

    It 'supports a custom directory during quiet installation and repair' {
        # Exercise a path containing spaces, then remove the product even after failure.
        try {
            Invoke-TestMsi @('/i', ('"{0}"' -f $script:msi), ('INSTALLROOT="{0}"' -f $script:customRoot), '/qn', '/norestart')
            $script:customDll | Should -Exist
            (Get-TestRegistryValues $script:registryPath).Dll | Should -Be $script:customDll
            (Get-TestRegistryValues $script:ownershipPath).InstallRoot.TrimEnd('\') | Should -Be $script:customRoot
            Remove-Item -LiteralPath $script:customDll -Force
            Invoke-TestMsi @('/fa', ('"{0}"' -f $script:msi), '/qn', '/norestart')
            $script:customDll | Should -Exist
            (Get-TestRegistryValues $script:registryPath).Dll | Should -Be $script:customDll
        } finally {
            Invoke-TestMsi @('/x', ('"{0}"' -f $script:msi), '/qn', '/norestart')
        }
        $script:customDll | Should -Not -Exist
        Get-TestRegistryValues $script:registryPath | Should -BeNullOrEmpty
        (Get-TestRegistryValues $script:unrelatedName).Name | Should -Be $script:originalName
    }

    It 'supports basic progress UI without requiring wizard input' {
        # /qb displays progress without asking for the installation directory.
        try {
            Invoke-TestMsi @('/i', ('"{0}"' -f $script:msi), '/qb', '/norestart')
            $script:dll | Should -Exist
            (Get-TestRegistryValues $script:registryPath).Dll | Should -Be $script:dll
        } finally {
            Invoke-TestMsi @('/x', ('"{0}"' -f $script:msi), '/qn', '/norestart')
        }
        $script:dll | Should -Not -Exist
        Get-TestRegistryValues $script:registryPath | Should -BeNullOrEmpty
    }
}

AfterAll {
    # Leave the disposable test machine clean even if an assertion fails.
    if ((Test-Path -LiteralPath $script:dll) -or (Test-Path -LiteralPath $script:customDll)) {
        Invoke-TestMsi @('/x', ('"{0}"' -f $script:msi), '/qn', '/norestart')
    }
    if ($script:registry) { $script:registry.Dispose() }
}
