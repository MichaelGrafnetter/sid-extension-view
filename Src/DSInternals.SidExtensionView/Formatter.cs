// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

namespace DSInternals.SidExtensionView;

using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;
using unsafe CryptFormatObjectCallback = delegate* unmanaged[Stdcall]<
    CertificateEncodingTypes, CryptFormatType, CryptFormatStringOptions,
    nint, byte*, byte*, uint, byte*, uint*, global::Windows.Win32.Foundation.BOOL>;

/// <summary>Exports the native Crypt32 formatter for the Active Directory SID extension.</summary>
/// <remarks>
/// CryptFormatObjectCallback aliases the native CryptFormatObject signature in wincrypt.h.
/// The function pointer preserves the Stdcall ABI without allocating or marshalling a managed delegate.
/// </remarks>
internal static unsafe class Formatter
{
    /// <summary>Whether Windows has pinned this Native AOT module until process exit.</summary>
    private static bool modulePinned;

    /// <summary>Formats the SID extension using the CryptDllFormatObject calling convention.</summary>
    /// <remarks>
    /// The ABI matches <see href="https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptformatobject">CryptFormatObject</see>
    /// in wincrypt.h. CRYPT_OID_FORMAT_OBJECT_FUNC names the installable formatter function set.
    /// The native export name remains FormatSidExtension, matching the installer's FuncName registration.
    /// </remarks>
    /// <param name="encoding">Combined certificate and message encoding flags.</param>
    /// <param name="formatType">Reserved format type; callers pass <see cref="CryptFormatType.Reserved"/>.</param>
    /// <param name="flags">String formatting options, including multiline output.</param>
    /// <param name="formatStruct">Reserved formatting structure, currently unused.</param>
    /// <param name="oid">Null-terminated ANSI extension OID; integer resource IDs are rejected.</param>
    /// <param name="encoded">Pointer to the DER extension value.</param>
    /// <param name="encodedSize">Number of bytes available at <paramref name="encoded"/>.</param>
    /// <param name="output">Optional caller-allocated buffer for the null-terminated UTF-16 result.</param>
    /// <param name="outputSize">Optional size in bytes; receives the required size including the terminator.</param>
    /// <returns>Win32 TRUE on success; FALSE with the thread's last error set on failure.</returns>
    [SuppressMessage("Design", "CA1031:Do not catch general exception types",
        Justification = "Managed exceptions must not escape the unmanaged Crypt32 callback.")]
    [UnmanagedCallersOnly(EntryPoint = "FormatSidExtension", CallConvs = [typeof(CallConvStdcall)])]
    internal static BOOL FormatSidExtensionExport(CertificateEncodingTypes encoding,
        CryptFormatType formatType, CryptFormatStringOptions flags, nint formatStruct,
        byte* oid, byte* encoded, uint encodedSize, byte* output, uint* outputSize)
    {
        try
        {
            // Crypt32 may release its DLL reference. Native AOT does not support
            // unloading, so pin the module containing this exported function.
            if (!PinModule())
            {
                return Fail(WIN32_ERROR.ERROR_DLL_INIT_FAILED);
            }

            return FormatSidExtensionCore(encoding, flags, oid, encoded, encodedSize, output, outputSize);
        }
        catch (Exception)
        {
            // Module-pinning failures must not throw across the unmanaged boundary.
            return Fail(WIN32_ERROR.ERROR_INVALID_DATA);
        }
    }

    /// <summary>Validates and formats one SID extension using the Crypt32 buffer contract.</summary>
    /// <remarks>The native entry point handles module lifetime before invoking this method.</remarks>
    /// <param name="encoding">Combined certificate and message encoding flags.</param>
    /// <param name="flags">String formatting options, including multiline output.</param>
    /// <param name="oid">Null-terminated ANSI extension OID; integer resource IDs are rejected.</param>
    /// <param name="encoded">Pointer to the DER extension value.</param>
    /// <param name="encodedSize">Number of bytes available at <paramref name="encoded"/>.</param>
    /// <param name="output">Optional caller-allocated buffer for the null-terminated UTF-16 result.</param>
    /// <param name="outputSize">Optional size in bytes; receives the required size including the terminator.</param>
    /// <returns>Win32 TRUE on success; FALSE with the thread's last error set on failure.</returns>
    [SuppressMessage("Design", "CA1031:Do not catch general exception types",
        Justification = "Crypt32 requires all parsing failures to be reported as a Win32 error.")]
    internal static BOOL FormatSidExtensionCore(CertificateEncodingTypes encoding,
        CryptFormatStringOptions flags, byte* oid, byte* encoded, uint encodedSize,
        byte* output, uint* outputSize)
    {
        try
        {
            if ((encoding & (CertificateEncodingTypes)PInvoke.CERT_ENCODING_TYPE_MASK) != CertificateEncodingTypes.X509Asn ||
                encoded == null || encodedSize == 0 || encodedSize > SidExtensionDecoder.MaximumEncodedLength ||
                (output != null && outputSize == null) || !IsOurOid(oid))
            {
                return Fail(WIN32_ERROR.ERROR_INVALID_PARAMETER);
            }

            string sid = SidExtensionDecoder.Decode(new ReadOnlySpan<byte>(encoded, checked((int)encodedSize))).Value;
            string text = (flags & CryptFormatStringOptions.MultiLine) != 0 ? "Security Identifier (SID): " + sid : sid;

            // Crypt32 expects a null-terminated UTF-16 string. Report the size
            // in bytes, including one additional UTF-16 character for the NUL.
            uint required = checked((uint)(text.Length + 1) * sizeof(char));
            if (outputSize == null)
            {
                return true;
            }

            uint available = *outputSize;
            *outputSize = required;
            if (output == null)
            {
                return true;
            }

            // Do not partially write a short buffer; callers commonly query the
            // required byte count first and then allocate exactly that amount.
            if (available < required)
            {
                return Fail(WIN32_ERROR.ERROR_MORE_DATA);
            }

            // The caller owns the buffer. Include its final terminator slot in
            // the span, then write the NUL explicitly; CopyTo copies only text.
            var destination = new Span<char>((char*)output, text.Length + 1);
            text.AsSpan().CopyTo(destination);
            destination[text.Length] = '\0';
            return true;
        }
        catch (Exception)
        {
            // Managed exceptions must never cross the unmanaged export boundary.
            return Fail(WIN32_ERROR.ERROR_INVALID_DATA);
        }
    }

    /// <summary>Pins the library containing the native export for the lifetime of the process.</summary>
    /// <returns>Whether the library is pinned.</returns>
    private static bool PinModule()
    {
        if (Volatile.Read(ref modulePinned))
        {
            return true;
        }

        CryptFormatObjectCallback address = &FormatSidExtensionExport;

        // The raw Win32 overload requires writable handle storage. The returned
        // handle is unused because the PIN flag keeps the DLL loaded until exit.
        HMODULE module;
        if (!PInvoke.GetModuleHandleEx(
            PInvoke.GET_MODULE_HANDLE_EX_FLAG_PIN | PInvoke.GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            (char*)address, &module))
        {
            return false;
        }

        Volatile.Write(ref modulePinned, true);
        return true;
    }

    /// <summary>Recognizes the Active Directory SID extension OID, 1.3.6.1.4.1.311.25.2.</summary>
    /// <param name="oid">The caller-supplied ANSI OID pointer.</param>
    /// <returns>Whether the complete string identifies the SID extension.</returns>
    private static bool IsOurOid(byte* oid)
    {
        // Crypt32 also accepts integer structure IDs encoded as pointers whose
        // high word is zero. Reject these before dereferencing the OID pointer.
        if ((nuint)oid <= ushort.MaxValue)
        {
            return false;
        }

        // Compare the ANSI string byte by byte with szOID_NTDS_CA_SECURITY_EXT.
        // This avoids allocating a managed string or scanning past the known
        // OID length; a mismatch, including an early NUL, fails immediately.
        for (int index = 0; index < SidExtensionDecoder.ExtensionOid.Length; index++)
        {
            if (oid[index] != SidExtensionDecoder.ExtensionOid[index])
            {
                return false;
            }
        }

        // Require the terminating NUL here so a longer OID with the same prefix
        // cannot be mistaken for this extension.
        return oid[SidExtensionDecoder.ExtensionOid.Length] == 0;
    }

    /// <summary>Sets the Win32 thread error and returns FALSE.</summary>
    /// <param name="error">The Windows error code describing the failure.</param>
    /// <returns>Zero, the native BOOL value FALSE.</returns>
    private static BOOL Fail(WIN32_ERROR error)
    {
        PInvoke.SetLastError(error);
        return false;
    }
}
