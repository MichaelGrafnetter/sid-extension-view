// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

namespace DSInternals.SidExtensionView.Tests;

using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Windows.Win32.Foundation;

/// <summary>Exercises the formatter's Win32 input, output-buffer, and error contracts.</summary>
[TestClass]
[SuppressMessage("Performance", "CA1812:Avoid uninstantiated internal classes",
    Justification = "MSTest discovers and constructs this test class.")]
internal sealed unsafe class FormatterTests
{
    /// <summary>The public certificate fixture copied beside the test assembly.</summary>
    private const string SampleCertificateFileName = "sample.cer";

    /// <summary>The synthetic account SID stored in the repository's sample certificate.</summary>
    private const string SampleSid = "S-1-5-21-2730919207-3013119085-2931409294-1101";

    /// <summary>A recognizable character used to detect writes outside the declared output.</summary>
    private const char GuardCharacter = '\uCCCC';

    /// <summary>Gets the null-terminated ANSI OID passed by a native Crypt32 caller.</summary>
    /// <value>The Active Directory SID extension OID followed by its NUL terminator.</value>
    private static ReadOnlySpan<byte> ExtensionOid => "1.3.6.1.4.1.311.25.2\0"u8;

    /// <summary>Checks byte counts, complete UTF-16 output, its NUL terminator, and guard characters.</summary>
    /// <param name="options">The requested Crypt32 string-format flags.</param>
    /// <param name="multiline">Whether the expected value includes the descriptive prefix.</param>
    [TestMethod]
    [DataRow(CryptFormatStringOptions.None, false)]
    [DataRow(CryptFormatStringOptions.MultiLine, true)]
    [DataRow(CryptFormatStringOptions.NoHex, false)]
    [DataRow(CryptFormatStringOptions.MultiLine | CryptFormatStringOptions.NoHex, true)]
    public void FormatsIntoCallerBuffer(CryptFormatStringOptions options, bool multiline)
    {
        using X509Certificate2 certificate = LoadCertificate();
        byte[] encoded = ReadExtension(certificate);
        string expected = multiline ? "Security Identifier (SID): " + SampleSid : SampleSid;
        uint required = checked((uint)(expected.Length + 1) * sizeof(char));
        fixed (byte* oid = ExtensionOid)
        fixed (byte* data = encoded)
        {
            // Crypt32 first asks how many bytes to allocate, including the final NUL.
            uint size = 0;
            Assert.IsTrue(Format(
                CertificateEncodingTypes.X509Asn, options, oid, data, (uint)encoded.Length, null, &size));
            Assert.AreEqual(required, size);

            // Supply extra capacity as well as an inaccessible-to-the-formatter
            // leading guard. The formatter must write only its complete string.
            char[] buffer = new char[expected.Length + 5];
            Array.Fill(buffer, GuardCharacter);
            fixed (char* output = buffer)
            {
                size = checked((uint)(buffer.Length - 1) * sizeof(char));
                Assert.IsTrue(Format(
                    CertificateEncodingTypes.X509Asn, options, oid, data, (uint)encoded.Length,
                    (byte*)(output + 1), &size));
            }

            Assert.AreEqual(required, size);
            Assert.AreEqual(GuardCharacter, buffer[0]);
            Assert.AreEqual(expected, new string(buffer, 1, expected.Length));
            Assert.AreEqual('\0', buffer[expected.Length + 1]);
            Assert.AreEqual(-1, buffer.AsSpan(expected.Length + 2).IndexOfAnyExcept(GuardCharacter));
        }
    }

    /// <summary>Checks that a short output buffer is untouched and receives the required byte count.</summary>
    /// <param name="available">The caller's deliberately insufficient byte count.</param>
    [TestMethod]
    [DataRow(0u)]
    [DataRow(1u)]
    [DataRow(3u)]
    public void RejectsShortBuffer(uint available)
    {
        using X509Certificate2 certificate = LoadCertificate();
        byte[] encoded = ReadExtension(certificate);
        byte[] buffer = new byte[16];
        Array.Fill(buffer, (byte)0xCC);
        fixed (byte* oid = ExtensionOid)
        fixed (byte* data = encoded)
        fixed (byte* output = buffer)
        {
            AssertFailure(WIN32_ERROR.ERROR_MORE_DATA, oid, data, (uint)encoded.Length, output, &available);
        }

        Assert.AreEqual(checked((uint)(SampleSid.Length + 1) * sizeof(char)), available);
        Assert.AreEqual(-1, buffer.AsSpan().IndexOfAnyExcept((byte)0xCC));
    }

    /// <summary>Accepts an X.509 encoding combined with PKCS #7 message flags and an optional size pointer.</summary>
    [TestMethod]
    public void AcceptsCombinedEncodingAndNoOutput()
    {
        using X509Certificate2 certificate = LoadCertificate();
        byte[] encoded = ReadExtension(certificate);
        fixed (byte* oid = ExtensionOid)
        fixed (byte* data = encoded)
        {
            Assert.IsTrue(Format(
                CertificateEncodingTypes.X509Asn | CertificateEncodingTypes.Pkcs7Asn,
                CryptFormatStringOptions.None, oid, data, (uint)encoded.Length, null, null));
        }
    }

    /// <summary>Rejects absent, wrong, truncated, and longer OIDs, including Crypt32 integer resource IDs.</summary>
    [TestMethod]
    public void RejectsOtherObjectIdentifiers()
    {
        using X509Certificate2 certificate = LoadCertificate();
        byte[] encoded = ReadExtension(certificate);
        fixed (byte* data = encoded)
        {
            uint size = 0;
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, null, data, (uint)encoded.Length, null, &size);

            // Crypt32's integer structure identifiers have a zero high word.
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, (byte*)42, data, (uint)encoded.Length, null, &size);
            foreach (byte[] candidate in new byte[][]
            {
                "\0"u8.ToArray(),
                "1.2.3\0"u8.ToArray(),
                "1.3.6.1.4.1.311.25.\0"u8.ToArray(),
                "1.3.6.1.4.1.311.25.2.1\0"u8.ToArray(),
                "1.3.6.1.4.1.311.25.2X"u8.ToArray(),
            })
            {
                // Every candidate has readable storage through its first mismatch.
                fixed (byte* oid = candidate)
                {
                    AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, oid, data, (uint)encoded.Length, null, &size);
                }
            }
        }
    }

    /// <summary>Rejects invalid pointers, lengths, encoding flags, and missing output-size storage.</summary>
    [TestMethod]
    public void RejectsInvalidParameters()
    {
        using X509Certificate2 certificate = LoadCertificate();
        byte[] encoded = ReadExtension(certificate);
        byte[] oversized = new byte[SidExtensionDecoder.MaximumEncodedLength + 1];
        fixed (byte* oid = ExtensionOid)
        fixed (byte* data = encoded)
        fixed (byte* largeData = oversized)
        {
            uint size = 0;
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, oid, null, 1, null, &size);
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, oid, data, 0, null, &size);
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, oid, largeData, (uint)oversized.Length, null, &size);
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, oid, data, uint.MaxValue, null, &size);
            byte output = 0xCC;
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, oid, data, (uint)encoded.Length, &output, null);
            Assert.AreEqual((byte)0xCC, output);
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, oid, data, (uint)encoded.Length, null, &size,
                CertificateEncodingTypes.None);
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, oid, data, (uint)encoded.Length, null, &size,
                CertificateEncodingTypes.Pkcs7Asn);

            // Bit 1 is not X509_ASN_ENCODING, even if message-encoding bits are present.
            AssertFailure(WIN32_ERROR.ERROR_INVALID_PARAMETER, oid, data, (uint)encoded.Length, null, &size,
                (CertificateEncodingTypes)2 | CertificateEncodingTypes.Pkcs7Asn);
        }
    }

    /// <summary>Ensures malformed DER becomes ERROR_INVALID_DATA instead of escaping as an exception.</summary>
    [TestMethod]
    public void ConvertsMalformedDerToWin32Error()
    {
        // A SEQUENCE claims two content bytes but contains only one context tag.
        ReadOnlySpan<byte> malformed = [0x30, 0x02, 0xA0];
        fixed (byte* oid = ExtensionOid)
        fixed (byte* data = malformed)
        {
            uint size = 0;
            AssertFailure(WIN32_ERROR.ERROR_INVALID_DATA, oid, data, (uint)malformed.Length, null, &size);
            Assert.AreEqual(0u, size);
        }
    }

    /// <summary>Opens the public-only certificate copied beside the test assembly.</summary>
    /// <returns>A certificate that the caller must dispose.</returns>
    private static X509Certificate2 LoadCertificate() =>
        X509CertificateLoader.LoadCertificateFromFile(Path.Combine(AppContext.BaseDirectory, SampleCertificateFileName));

    /// <summary>Finds the encoded SID extension in the sample certificate.</summary>
    /// <param name="certificate">The loaded sample certificate.</param>
    /// <returns>The extension's DER value, without its outer certificate OCTET STRING.</returns>
    private static byte[] ReadExtension(X509Certificate2 certificate) =>
        certificate.Extensions[SidExtensionDecoder.ExtensionOid]?.RawData
        ?? throw new InvalidOperationException("The sample certificate has no SID extension.");

    /// <summary>Invokes the managed export through its unmanaged ABI with reserved parameters set to zero.</summary>
    /// <param name="encoding">The certificate/message encoding flags under test.</param>
    /// <param name="flags">The string-format flags under test.</param>
    /// <param name="oid">The ANSI OID pointer under test.</param>
    /// <param name="encoded">The DER input pointer under test.</param>
    /// <param name="encodedSize">The claimed input length in bytes.</param>
    /// <param name="output">The optional output buffer.</param>
    /// <param name="outputSize">The optional pointer to the output byte count.</param>
    /// <returns>The native BOOL returned by the formatter.</returns>
    private static BOOL Format(CertificateEncodingTypes encoding, CryptFormatStringOptions flags,
        byte* oid, byte* encoded, uint encodedSize, byte* output, uint* outputSize)
    {
        // The library supplies the typed function pointer, keeping its ABI in one place.
        var callback = Formatter.GetCallback();
        return callback(encoding, CryptFormatType.Reserved, flags, 0, oid, encoded, encodedSize, output, outputSize);
    }

    /// <summary>Invokes the native formatter and checks its failure contract.</summary>
    /// <param name="expected">The expected Win32 last-error code.</param>
    /// <param name="oid">The ANSI OID pointer under test.</param>
    /// <param name="encoded">The DER input pointer under test.</param>
    /// <param name="encodedSize">The claimed input length in bytes.</param>
    /// <param name="output">The optional output buffer.</param>
    /// <param name="outputSize">The optional pointer to the output byte count.</param>
    /// <param name="encoding">The certificate/message encoding flags under test.</param>
    private static void AssertFailure(WIN32_ERROR expected, byte* oid, byte* encoded, uint encodedSize,
        byte* output, uint* outputSize,
        CertificateEncodingTypes encoding = CertificateEncodingTypes.X509Asn)
    {
        Marshal.SetLastSystemError(1234);
        BOOL result = Format(
            encoding, CryptFormatStringOptions.None, oid, encoded, encodedSize, output, outputSize);

        // Read the OS error immediately; no assertion or other native call may
        // intervene between the formatter and this thread-local error lookup.
        WIN32_ERROR actual = (WIN32_ERROR)Marshal.GetLastSystemError();
        Assert.IsFalse(result);
        Assert.AreEqual(expected, actual);
    }
}
