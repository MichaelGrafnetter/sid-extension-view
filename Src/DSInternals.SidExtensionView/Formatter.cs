// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

namespace DSInternals.SidExtensionView;

using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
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
internal static class Formatter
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
    internal static unsafe BOOL FormatSidExtensionExport(CertificateEncodingTypes encoding,
        CryptFormatType formatType, CryptFormatStringOptions flags, nint formatStruct,
        byte* oid, byte* encoded, uint encodedSize, byte* output, uint* outputSize)
    {
        try
        {
            // Crypt32 may release its DLL reference. Native AOT does not support
            // unloading, so pin the module containing this exported function.
            if (!PinModule())
            {
                return FailOnError(WIN32_ERROR.ERROR_DLL_INIT_FAILED);
            }

            if (encoded == null || encodedSize == 0 || encodedSize > SidExtensionDecoder.MaximumEncodedLength ||
                (output != null && outputSize == null))
            {
                return FailOnError(WIN32_ERROR.ERROR_INVALID_PARAMETER);
            }

            // Validate native lengths before constructing a span over caller-owned memory.
            ReadOnlySpan<byte> oidValue = ReadOid(oid);
            var encodedValue = new ReadOnlySpan<byte>(encoded, checked((int)encodedSize));
            string text = FormatSidExtensionCore(encoding, oidValue, encodedValue, flags);

            // Crypt32 expects a null-terminated UTF-16 string. Report the size
            // in bytes, including one additional UTF-16 character for the NUL.
            uint required = checked((uint)(text.Length + 1) * sizeof(char));
            if (outputSize == null)
            {
                return true;
            }

            // Save the caller's buffer capacity before reporting the required byte count.
            // A null output buffer requests only that size; no text is written.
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
                return FailOnError(WIN32_ERROR.ERROR_MORE_DATA);
            }

            // The caller owns the buffer. Include its final terminator slot in
            // the span, then write the NUL explicitly; CopyTo copies only text.
            var destination = new Span<char>((char*)output, text.Length + 1);
            text.AsSpan().CopyTo(destination);
            destination[text.Length] = '\0';
            return true;
        }
        catch (ArgumentException)
        {
            return FailOnError(WIN32_ERROR.ERROR_INVALID_PARAMETER);
        }
        catch (Exception)
        {
            // Managed exceptions must never cross the unmanaged export boundary.
            return FailOnError(WIN32_ERROR.ERROR_INVALID_DATA);
        }
    }

    /// <summary>Formats a DER-encoded SID extension without accessing native memory.</summary>
    /// <param name="encoding">Combined certificate and message encoding flags.</param>
    /// <param name="oid">The ANSI extension OID bytes, excluding the terminating NUL.</param>
    /// <param name="encoded">The complete DER extension value.</param>
    /// <param name="flags">String formatting options, including multiline output.</param>
    /// <returns>The formatted SID.</returns>
    /// <exception cref="ArgumentException">The encoding or extension OID is not supported.</exception>
    /// <exception cref="AsnContentException">The DER extension or contained SID is invalid.</exception>
    internal static string FormatSidExtensionCore(CertificateEncodingTypes encoding, ReadOnlySpan<byte> oid,
        ReadOnlySpan<byte> encoded, CryptFormatStringOptions flags)
    {
        if ((encoding & CertificateEncodingTypes.CertificateEncodingMask) != CertificateEncodingTypes.X509Asn)
        {
            throw new ArgumentException("X.509 ASN.1 encoding is required.", nameof(encoding));
        }

        if (!IsOurOid(oid))
        {
            throw new ArgumentException("The OID does not identify the Active Directory SID extension.", nameof(oid));
        }

        string sid = SidExtensionDecoder.Decode(encoded).Value;
        return (flags & CryptFormatStringOptions.MultiLine) != 0 ? "Security Identifier (SID): " + sid : sid;
    }

    /// <summary>Gets the formatter's complete unmanaged callback signature.</summary>
    /// <returns>The typed unmanaged function pointer, without allocating a managed delegate.</returns>
    internal static unsafe CryptFormatObjectCallback GetCallback() =>
        &FormatSidExtensionExport;

    /// <summary>Recognizes the Active Directory SID extension OID, 1.3.6.1.4.1.311.25.2.</summary>
    /// <param name="oid">The ANSI OID bytes, excluding the terminating NUL.</param>
    /// <returns>Whether the complete string identifies the SID extension.</returns>
    internal static bool IsOurOid(ReadOnlySpan<byte> oid) =>
        Ascii.Equals(oid, SidExtensionDecoder.ExtensionOid.AsSpan());

    /// <summary>Pins the library containing the native export for the lifetime of the process.</summary>
    /// <returns>Whether pinning succeeded or is unnecessary under the JIT runtime.</returns>
    private static unsafe bool PinModule()
    {
        if (RuntimeFeature.IsDynamicCodeSupported)
        {
            // JIT-generated entry points do not belong to a Windows loader module.
            return true;
        }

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

    /// <summary>Reads a bounded native OID string without copying its contents.</summary>
    /// <param name="oid">The caller-supplied ANSI OID pointer.</param>
    /// <returns>The bytes before the NUL, or an empty span for a resource ID or overlong OID.</returns>
    private static unsafe ReadOnlySpan<byte> ReadOid(byte* oid)
    {
        // Crypt32 also accepts integer structure IDs encoded as pointers whose
        // high word is zero. Reject these before dereferencing the OID pointer.
        if ((nuint)oid <= ushort.MaxValue)
        {
            return default;
        }

        // A C string has no supplied length. Find its NUL before creating the
        // span so short strings are not read past their terminator. The limit
        // includes the terminator of the only OID this formatter recognizes.
        for (int length = 0; length <= SidExtensionDecoder.ExtensionOid.Length; length++)
        {
            if (oid[length] == 0)
            {
                return new ReadOnlySpan<byte>(oid, length);
            }
        }

        return default;
    }

    /// <summary>Converts a Windows error code to the native callback's success/failure result.</summary>
    /// <param name="error">NO_ERROR on success, or the Windows error code describing the failure.</param>
    /// <returns>True for NO_ERROR; otherwise false with the Windows thread error set.</returns>
    private static bool FailOnError(WIN32_ERROR error)
    {
        if (error == WIN32_ERROR.NO_ERROR)
        {
            return true;
        }

        // Crypt32 reads the real Windows thread error, not .NET's cached P/Invoke error.
        Marshal.SetLastSystemError(unchecked((int)error));
        return false;
    }
}
