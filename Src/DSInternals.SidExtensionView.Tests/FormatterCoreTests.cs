// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

namespace DSInternals.SidExtensionView.Tests;

using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

/// <summary>Exercises the formatter's managed, span-based input boundary.</summary>
[TestClass]
[SuppressMessage("Performance", "CA1812:Avoid uninstantiated internal classes",
    Justification = "MSTest discovers and constructs this test class.")]
internal sealed class FormatterCoreTests
{
    /// <summary>The certificate fixture copied beside the test assembly.</summary>
    private const string SampleCertificateFileName = "sample.cer";

    /// <summary>The synthetic account SID stored in the repository's sample certificate.</summary>
    private const string SampleSid = "S-1-5-21-2730919207-3013119085-2931409294-1101";

    /// <summary>Verifies that the checked-in certificate is the intended public-only fixture.</summary>
    [TestMethod]
    public void ReadsRepositoryCertificate()
    {
        using X509Certificate2 certificate = LoadCertificate();
        Assert.IsFalse(certificate.HasPrivateKey);
        Assert.AreEqual(certificate.Subject, certificate.Issuer);
        Assert.AreEqual("john.doe@contoso.com", certificate.GetNameInfo(X509NameType.UpnName, false));
        Assert.AreEqual(SampleSid, SidExtensionDecoder.Decode(ReadExtension(certificate)).Value);
    }

    /// <summary>Checks formatting without native pointers or a published Native AOT DLL.</summary>
    /// <param name="options">The requested Crypt32 string-format flags.</param>
    /// <param name="multiline">Whether the expected value includes the descriptive prefix.</param>
    [TestMethod]
    [DataRow(CryptFormatStringOptions.None, false)]
    [DataRow(CryptFormatStringOptions.MultiLine, true)]
    [DataRow(CryptFormatStringOptions.NoHex, false)]
    [DataRow(CryptFormatStringOptions.MultiLine | CryptFormatStringOptions.NoHex, true)]
    public void FormatsManagedInput(CryptFormatStringOptions options, bool multiline)
    {
        using X509Certificate2 certificate = LoadCertificate();
        byte[] encoded = ReadExtension(certificate);
        byte[] oid = Encoding.ASCII.GetBytes(SidExtensionDecoder.ExtensionOid);

        string text = Formatter.FormatSidExtensionCore(CertificateEncodingTypes.X509Asn, oid, encoded, options);
        Assert.AreEqual(multiline ? "Security Identifier (SID): " + SampleSid : SampleSid, text);
    }

    /// <summary>Checks certificate-encoding flags while allowing independent message-encoding flags.</summary>
    /// <param name="encoding">The certificate/message encoding flags under test.</param>
    /// <param name="accepted">Whether the certificate-encoding bits select X.509 ASN.1.</param>
    [TestMethod]
    [DataRow(CertificateEncodingTypes.X509Asn, true)]
    [DataRow(CertificateEncodingTypes.X509Asn | CertificateEncodingTypes.Pkcs7Asn, true)]
    [DataRow(CertificateEncodingTypes.None, false)]
    [DataRow(CertificateEncodingTypes.Pkcs7Asn, false)]
    [DataRow((CertificateEncodingTypes)2 | CertificateEncodingTypes.Pkcs7Asn, false)]
    public void ValidatesEncoding(CertificateEncodingTypes encoding, bool accepted)
    {
        using X509Certificate2 certificate = LoadCertificate();
        byte[] encoded = ReadExtension(certificate);
        byte[] oid = Encoding.ASCII.GetBytes(SidExtensionDecoder.ExtensionOid);

        if (accepted)
        {
            Assert.AreEqual(SampleSid, Formatter.FormatSidExtensionCore(encoding, oid, encoded, CryptFormatStringOptions.None));
        }
        else
        {
            ArgumentException exception = Assert.ThrowsExactly<ArgumentException>(() =>
                Formatter.FormatSidExtensionCore(encoding, oid, encoded, CryptFormatStringOptions.None));
            Assert.AreEqual("encoding", exception.ParamName);
        }
    }

    /// <summary>Ensures malformed and oversized DER raises the decoder's ASN.1 exception.</summary>
    [TestMethod]
    public void RejectsInvalidInput()
    {
        byte[] oid = Encoding.ASCII.GetBytes(SidExtensionDecoder.ExtensionOid);

        // The middle value is a truncated SEQUENCE; the last exceeds the decoder's limit.
        foreach (byte[] encoded in new byte[][]
        {
            [],
            [0x30, 0x02, 0xA0],
            new byte[SidExtensionDecoder.MaximumEncodedLength + 1],
        })
        {
            Assert.ThrowsExactly<AsnContentException>(() =>
                Formatter.FormatSidExtensionCore(CertificateEncodingTypes.X509Asn, oid, encoded, CryptFormatStringOptions.None));
        }
    }

    /// <summary>Recognizes only the complete SID extension OID without allocating a managed string.</summary>
    [TestMethod]
    public void ComparesObjectIdentifiers()
    {
        using X509Certificate2 certificate = LoadCertificate();
        byte[] encoded = ReadExtension(certificate);
        byte[] oid = Encoding.ASCII.GetBytes(SidExtensionDecoder.ExtensionOid);
        string text = Formatter.FormatSidExtensionCore(CertificateEncodingTypes.X509Asn, oid, encoded,
            CryptFormatStringOptions.None);
        Assert.AreEqual(SampleSid, text);

        // Every shorter prefix must fail, including an empty span.
        for (int length = 0; length < oid.Length; length++)
        {
            AssertInvalidObjectIdentifier(oid[..length], encoded);
        }

        AssertInvalidObjectIdentifier("1.3.6.1.4.1.311.25.2.1"u8.ToArray(), encoded);
        AssertInvalidObjectIdentifier("1.3.6.1.4.1.311.25.2\0"u8.ToArray(), encoded);
        AssertInvalidObjectIdentifier("1.3.6.1.4.1.311.25.3"u8.ToArray(), encoded);
    }

    /// <summary>Checks exact OID equality, including slices, missing input, prefixes, and suffixes.</summary>
    [TestMethod]
    public void ComparesOidBytesDirectly()
    {
        byte[] oid = Encoding.ASCII.GetBytes(SidExtensionDecoder.ExtensionOid);
        Assert.IsTrue(Formatter.IsOurOid(oid));
        Assert.IsFalse(Formatter.IsOurOid(default));

        // A span may begin in the middle of a larger buffer; only its selected bytes matter.
        byte[] padded = [0xFF, .. oid, 0xFF];
        Assert.IsTrue(Formatter.IsOurOid(padded.AsSpan(1, oid.Length)));

        for (int length = 0; length < oid.Length; length++)
        {
            Assert.IsFalse(Formatter.IsOurOid(oid.AsSpan(0, length)));
        }

        Assert.IsFalse(Formatter.IsOurOid("1.3.6.1.4.1.311.25.2.1"u8));
        Assert.IsFalse(Formatter.IsOurOid("1.3.6.1.4.1.311.25.2\0"u8));
    }

    /// <summary>Rejects differing ASCII bytes, embedded NULs, and non-ASCII bytes at every position.</summary>
    /// <param name="replacement">The byte to substitute into the otherwise valid OID.</param>
    [TestMethod]
    [DataRow(0x00)]
    [DataRow((int)'X')]
    [DataRow(0x80)]
    [DataRow(0xFF)]
    public void RejectsDifferentOidBytes(int replacement)
    {
        byte[] oid = Encoding.ASCII.GetBytes(SidExtensionDecoder.ExtensionOid);

        // Each candidate has the correct length and differs at exactly one position.
        for (int index = 0; index < oid.Length; index++)
        {
            byte original = oid[index];
            oid[index] = checked((byte)replacement);
            Assert.IsFalse(Formatter.IsOurOid(oid), $"Unexpected match at byte {index}.");
            oid[index] = original;
        }
    }

    /// <summary>Checks that an unrecognized OID raises an exception naming that parameter.</summary>
    /// <param name="oid">The OID bytes under test.</param>
    /// <param name="encoded">A valid DER extension value.</param>
    private static void AssertInvalidObjectIdentifier(byte[] oid, byte[] encoded)
    {
        ArgumentException exception = Assert.ThrowsExactly<ArgumentException>(() =>
            Formatter.FormatSidExtensionCore(CertificateEncodingTypes.X509Asn, oid, encoded, CryptFormatStringOptions.None));
        Assert.AreEqual("oid", exception.ParamName);
    }

    /// <summary>Opens the certificate copied beside the test assembly.</summary>
    /// <returns>A certificate that the caller must dispose.</returns>
    private static X509Certificate2 LoadCertificate() =>
        X509CertificateLoader.LoadCertificateFromFile(Path.Combine(AppContext.BaseDirectory, SampleCertificateFileName));

    /// <summary>Finds the encoded SID extension in the sample certificate.</summary>
    /// <param name="certificate">The loaded sample certificate.</param>
    /// <returns>The extension's DER value, without its outer certificate OCTET STRING.</returns>
    private static byte[] ReadExtension(X509Certificate2 certificate) =>
        certificate.Extensions[SidExtensionDecoder.ExtensionOid]?.RawData
        ?? throw new InvalidOperationException("The sample certificate has no SID extension.");
}
