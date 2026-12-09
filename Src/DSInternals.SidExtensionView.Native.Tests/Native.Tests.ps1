<#
.SYNOPSIS
Tests the published SID Extension View native DLL.
.DESCRIPTION
Loads the real export and checks its Win32 contract and module pinning.
Run in a fresh PowerShell process matching the DLL's architecture. A successful
pin keeps the DLL loaded until that process exits.
.PARAMETER LibraryPath
Path to the published Native AOT DLL.
.OUTPUTS
None. Invoke-Pester reports the test results.
#>
#requires -Version 7.6
#requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.9.0' }
using namespace System.ComponentModel
using namespace System.Management.Automation
using namespace System.Runtime.InteropServices
using namespace System.Security.Cryptography.X509Certificates

[CmdletBinding()]
param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LibraryPath)

BeforeAll {
    [System.Management.Automation.ActionPreference]$ErrorActionPreference = 'Stop'
    Add-Type -Path "$PSScriptRoot/NativeMethods.cs"
    [string]$script:library = (Resolve-Path -LiteralPath $LibraryPath).Path
    if ([DSInternals.SidExtensionView.Native.Tests.NativeMethods]::GetModuleHandle($script:library) -ne [IntPtr]::Zero) {
        throw 'Run the native tests in a fresh PowerShell process.'
    }
    [IntPtr]$script:module = [NativeLibrary]::Load($script:library)
    [IntPtr]$script:address = [NativeLibrary]::GetExport($script:module, 'FormatSidExtension')
    [DSInternals.SidExtensionView.Native.Tests.NativeMethods+FormatCallback]$script:callback =
        [Marshal]::GetDelegateForFunctionPointer($script:address,
        [DSInternals.SidExtensionView.Native.Tests.NativeMethods+FormatCallback])

    [string]$script:expectedSid = 'S-1-5-21-2730919207-3013119085-2931409294-1101'
    [uint32]$script:required = ($script:expectedSid.Length + 1) * 2
    [string]$oid = '1.3.6.1.4.1.311.25.2'
    [X509Certificate2]$certificate = [X509CertificateLoader]::LoadCertificateFromFile(
        (Join-Path $PSScriptRoot '../DSInternals.SidExtensionView.Tests/sample.cer'))
    try { [byte[]]$script:encoded = $certificate.Extensions[$oid].RawData }
    finally { $certificate.Dispose() }

    # Keep every pointer caller-owned, so null pointers and zero capacity are distinct.
    [IntPtr]$script:oidPointer = [Marshal]::StringToHGlobalAnsi($oid)
    [IntPtr]$script:inputPointer = [Marshal]::AllocHGlobal($script:encoded.Length)
    [IntPtr]$script:outputPointer = [Marshal]::AllocHGlobal(512)
    [IntPtr]$script:sizePointer = [Marshal]::AllocHGlobal(4)
    [byte[]]$script:guard = [byte[]]::new(512)
    [Array]::Fill[byte]($script:guard, 0xCC)

    function Invoke-Formatter {
        <#
        .SYNOPSIS
        Calls the real export and throws Win32Exception on failure.
        .PARAMETER Encoding
        Certificate/message encoding flags; defaults to X509_ASN_ENCODING.
        .PARAMETER Flags
        Crypt32 string-format flags.
        .PARAMETER Oid
        ANSI OID pointer, including null or an integer resource ID.
        .PARAMETER Encoded
        Pointer to the DER input.
        .PARAMETER EncodedSize
        Claimed input length in bytes.
        .PARAMETER Output
        Output pointer; defaults to the buffer after its leading guard character.
        .PARAMETER OutputSize
        Pointer to the capacity/required byte count; may be null.
        .OUTPUTS
        None. Returns normally on success or throws System.ComponentModel.Win32Exception.
        #>
        [CmdletBinding()]
        [OutputType([void])]
        param(
            [uint32]$Encoding = 1,
            [uint32]$Flags = 0,
            [IntPtr]$Oid = $script:oidPointer,
            [IntPtr]$Encoded = $script:inputPointer,
            [uint32]$EncodedSize = $script:encoded.Length,
            [IntPtr]$Output = [IntPtr]::Add($script:outputPointer, 2),
            [IntPtr]$OutputSize = $script:sizePointer
        )
        [bool]$success = $script:callback.Invoke($Encoding, 0, $Flags, [IntPtr]::Zero,
            $Oid, $Encoded, $EncodedSize, $Output, $OutputSize)
        if (-not $success) {
            # The parameterless constructor reads the error cached by SetLastError on the delegate.
            throw [Win32Exception]::new()
        }
    }

    function Get-OutputBytes {
        <#
        .SYNOPSIS
        Copies the complete output allocation, including its guard bytes.
        .OUTPUTS
        System.Byte[]. The 512-byte output allocation.
        #>
        [CmdletBinding()]
        [OutputType([byte[]])]
        param()
        [byte[]]$bytes = [byte[]]::new($script:guard.Length)
        [Marshal]::Copy($script:outputPointer, $bytes, 0, $bytes.Length)
        return ,$bytes
    }
}

Describe 'Published native formatter' {
    BeforeEach {
        # Restore valid input and guard bytes before every independently runnable test.
        [Marshal]::Copy($script:encoded, 0, $script:inputPointer, $script:encoded.Length)
        [Marshal]::Copy($script:guard, 0, $script:outputPointer, $script:guard.Length)
        [Marshal]::WriteInt32($script:sizePointer, $script:guard.Length - 2)
    }

    It 'exports the exact FormatSidExtension symbol' {
        $script:address | Should -Not -Be ([IntPtr]::Zero)
        [NativeLibrary]::GetExport($script:module, 'FormatSidExtension') | Should -Be $script:address
    }

    It 'reports the required byte count for a null output pointer' {
        [Marshal]::WriteInt32($script:sizePointer, 0)
        Invoke-Formatter -Output 0
        [Marshal]::ReadInt32($script:sizePointer) | Should -Be $script:required
        [Convert]::ToHexString((Get-OutputBytes)) | Should -Be ([Convert]::ToHexString($script:guard))
    }

    It 'formats a complete UTF-16 string with flags <Flags>' -TestCases @(
        @{ Flags = 0; Multiline = $false }
        @{ Flags = 1; Multiline = $true }
        @{ Flags = 16; Multiline = $false }
        @{ Flags = 17; Multiline = $true }
    ) {
        param([uint32]$Flags, [bool]$Multiline)
        # CRYPT_FORMAT_STR_MULTI_LINE is 1; CRYPT_FORMAT_STR_NO_HEX is 16.
        [string]$text = if ($Multiline) { 'Security Identifier (SID): ' + $script:expectedSid } else { $script:expectedSid }
        [byte[]]$bytes = [Text.Encoding]::Unicode.GetBytes($text + [char]0)
        Invoke-Formatter -Flags $Flags
        [Marshal]::ReadInt32($script:sizePointer) | Should -Be $bytes.Length
        [byte[]]$expected = $script:guard.Clone()
        $bytes.CopyTo($expected, 2)
        [Convert]::ToHexString((Get-OutputBytes)) | Should -Be ([Convert]::ToHexString($expected))
    }

    It 'rejects a nonnull buffer with capacity <Capacity> without writing to it' -TestCases @(
        @{ Capacity = 0 }
        @{ Capacity = 1 }
        @{ Capacity = 3 }
    ) {
        param([int]$Capacity)
        [Marshal]::WriteInt32($script:sizePointer, $Capacity)
        [ErrorRecord]$failure = { Invoke-Formatter } | Should -Throw -ExceptionType ([Win32Exception]) -PassThru
        $failure.Exception.NativeErrorCode | Should -Be 234 # ERROR_MORE_DATA
        [Marshal]::ReadInt32($script:sizePointer) | Should -Be $script:required
        [Convert]::ToHexString((Get-OutputBytes)) | Should -Be ([Convert]::ToHexString($script:guard))
    }

    It 'accepts null output and size pointers with combined X.509 and PKCS #7 encoding' {
        { Invoke-Formatter -Encoding 0x10001 -Output 0 -OutputSize 0 } | Should -Not -Throw
    }

    It 'rejects a null size pointer when an output buffer is supplied' {
        [ErrorRecord]$failure = { Invoke-Formatter -OutputSize 0 } |
            Should -Throw -ExceptionType ([Win32Exception]) -PassThru
        $failure.Exception.NativeErrorCode | Should -Be 87 # ERROR_INVALID_PARAMETER
        [Convert]::ToHexString((Get-OutputBytes)) | Should -Be ([Convert]::ToHexString($script:guard))
    }

    It 'rejects a null encoded-data pointer' {
        [ErrorRecord]$failure = { Invoke-Formatter -Encoded 0 -EncodedSize 1 -Output 0 } |
            Should -Throw -ExceptionType ([Win32Exception]) -PassThru
        $failure.Exception.NativeErrorCode | Should -Be 87 # ERROR_INVALID_PARAMETER
    }

    It 'rejects an invalid input length of <Length> bytes' -TestCases @(
        @{ Length = 0 }
        @{ Length = 4097 }
        @{ Length = [uint32]::MaxValue }
    ) {
        param([uint32]$Length)
        # The decoder's input limit is 4096; oversized claims must fail before reading.
        [ErrorRecord]$failure = { Invoke-Formatter -EncodedSize $Length -Output 0 } |
            Should -Throw -ExceptionType ([Win32Exception]) -PassThru
        $failure.Exception.NativeErrorCode | Should -Be 87 # ERROR_INVALID_PARAMETER
    }

    It 'rejects certificate encoding <Encoding>' -TestCases @(
        @{ Encoding = 0 }
        @{ Encoding = 0x10000 }
        @{ Encoding = 0x10002 }
    ) {
        param([uint32]$Encoding)
        [ErrorRecord]$failure = { Invoke-Formatter -Encoding $Encoding -Output 0 } |
            Should -Throw -ExceptionType ([Win32Exception]) -PassThru
        $failure.Exception.NativeErrorCode | Should -Be 87 # ERROR_INVALID_PARAMETER
    }

    It 'rejects the null or integer-resource OID pointer <OidValue>' -TestCases @(
        @{ OidValue = 0 }
        @{ OidValue = 42 }
    ) {
        param([IntPtr]$OidValue)
        [ErrorRecord]$failure = { Invoke-Formatter -Oid $OidValue -Output 0 } |
            Should -Throw -ExceptionType ([Win32Exception]) -PassThru
        $failure.Exception.NativeErrorCode | Should -Be 87 # ERROR_INVALID_PARAMETER
    }

    It 'rejects a different OID' {
        [IntPtr]$oid = [Marshal]::StringToHGlobalAnsi('1.2.3')
        try {
            [ErrorRecord]$failure = { Invoke-Formatter -Oid $oid -Output 0 } |
                Should -Throw -ExceptionType ([Win32Exception]) -PassThru
        }
        finally { [Marshal]::FreeHGlobal($oid) }
        $failure.Exception.NativeErrorCode | Should -Be 87 # ERROR_INVALID_PARAMETER
    }

    It 'converts malformed DER into ERROR_INVALID_DATA' {
        # This SEQUENCE declares two content bytes but contains only one context tag.
        [byte[]]$malformed = 0x30, 0x02, 0xA0
        [Marshal]::Copy($malformed, 0, $script:inputPointer, $malformed.Length)
        [ErrorRecord]$failure = { Invoke-Formatter -EncodedSize $malformed.Length -Output 0 } |
            Should -Throw -ExceptionType ([Win32Exception]) -PassThru
        $failure.Exception.NativeErrorCode | Should -Be 13 # ERROR_INVALID_DATA
    }

    It 'remains loaded after its only loader reference is released' {
        # This test also works by itself. A successful call must first pin the module.
        Invoke-Formatter -Output 0
        [NativeLibrary]::Free($script:module)
        [DSInternals.SidExtensionView.Native.Tests.NativeMethods]::GetModuleHandle($script:library) | Should -Be $script:module
    }
}

AfterAll {
    [IntPtr]$pointer = [IntPtr]::Zero
    foreach ($pointer in $script:oidPointer, $script:inputPointer, $script:outputPointer, $script:sizePointer) {
        if ($pointer) { [Marshal]::FreeHGlobal($pointer) }
    }
    # Do not release another DLL reference here. The pinning test releases the one
    # acquired by BeforeAll; Native AOT libraries remain loaded until process exit.
}
