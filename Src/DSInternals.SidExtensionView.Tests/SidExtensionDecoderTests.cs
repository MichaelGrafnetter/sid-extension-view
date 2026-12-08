// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Text;
using DSInternals.SidExtensionView;
using Microsoft.VisualStudio.TestTools.UnitTesting;

[assembly: DiscoverInternals]

namespace DSInternals.SidExtensionView.Tests;

/// <summary>Exercises the DER structures and SID validation accepted by the formatter.</summary>
[TestClass]
[SuppressMessage("Performance", "CA1812:Avoid uninstantiated internal classes",
    Justification = "MSTest discovers and constructs this test class.")]
internal sealed class SidExtensionDecoderTests
{
    /// <summary>A representative domain account SID from the lab certificate.</summary>
    private const string AccountSid = "S-1-5-21-3288850392-3299536932-2614793081-1000";

    /// <summary>The SID layout allows fifteen unsigned 32-bit subauthorities.</summary>
    private const int MaximumSubAuthorityCount = 15;

    /// <summary>The constructed context-specific tag used by OtherName.</summary>
    private static readonly Asn1Tag ContextZero = new(TagClass.ContextSpecific, 0, true);

    /// <summary>Checks both documented and AD CS encodings.</summary>
    /// <param name="wrapped">Whether to include the implicit GeneralName wrapper.</param>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void DecodesOtherName(bool wrapped)
    {
        Assert.AreEqual(AccountSid, SidExtensionDecoder.Decode(Encode(AccountSid, wrapped)).Value);
    }

    /// <summary>Checks that the span overload reads only the supplied slice.</summary>
    [TestMethod]
    public void DecodesSlicedSpan()
    {
        byte[] encoded = Encode(AccountSid);

        // Sentinel bytes outside the slice must neither be read nor accepted as DER.
        byte[] surrounded = [0xFF, .. encoded, 0xFF];
        Assert.AreEqual(AccountSid, SidExtensionDecoder.Decode(surrounded.AsSpan(1, encoded.Length)).Value);
    }

    /// <summary>Checks the alternate hexadecimal spelling of a SID identifier authority.</summary>
    [TestMethod]
    public void AcceptsHexadecimalAuthority()
    {
        const string sid = "S-1-0xFFFFFFFFFFFF-4294967295";
        Assert.AreEqual("S-1-281474976710655-4294967295", SidExtensionDecoder.Decode(Encode(sid)).Value);
    }

    /// <summary>Checks the maximum decimal SID permitted by the SID layout.</summary>
    [TestMethod]
    public void AcceptsMaximumSid()
    {
        // Use the largest 48-bit authority and 32-bit subauthorities permitted
        // by the Windows SID binary representation.
        string sid = "S-1-281474976710655" + string.Concat(Enumerable.Repeat("-4294967295", MaximumSubAuthorityCount));
        Assert.AreEqual(sid, SidExtensionDecoder.Decode(Encode(sid)).Value);
    }

    /// <summary>Distinguishes a missing input array from malformed DER.</summary>
    [TestMethod]
    public void RejectsNull()
    {
        Assert.ThrowsExactly<ArgumentNullException>(() => SidExtensionDecoder.Decode(null!));
    }

    /// <summary>Rejects empty, oversized and every truncated form of a valid extension.</summary>
    [TestMethod]
    public void RejectsIncompleteInput()
    {
        AssertInvalid([]);
        AssertInvalid(new byte[SidExtensionDecoder.MaximumEncodedLength + 1]);
        byte[] valid = Encode(AccountSid);

        // Try every proper prefix, including truncation inside a DER length or value.
        for (int length = 0; length < valid.Length; length++)
        {
            AssertInvalid(valid[..length]);
        }
    }

    /// <summary>Rejects trailing DER, wrong tags, BER lengths, wrong OIDs and extra fields.</summary>
    [TestMethod]
    public void RejectsMalformedStructure()
    {
        byte[] valid = Encode(AccountSid);

        // A valid object followed by another byte is not one complete extension.
        AssertInvalid([.. valid, 0]);
        byte[] wrongOuterTag = (byte[])valid.Clone();
        wrongOuterTag[0] = 0x31; // Constructed SET, where SEQUENCE (0x30) is required.
        AssertInvalid(wrongOuterTag);

        // BER permits indefinite and redundant long-form lengths; DER permits neither.
        AssertInvalid([0x30, 0x80, .. valid[2..], 0, 0]);
        AssertInvalid([0x30, 0x81, valid[1], .. valid[2..]]);

        // Change one OtherName field at a time to identify the rejected condition.
        AssertInvalid(Encode(AccountSid, oid: "1.2.3"));
        AssertInvalid(Encode(AccountSid, extraField: true));
        AssertInvalid(Encode(AccountSid, explicitValue: false));
        AssertInvalid(Encode(AccountSid, valueTag: UniversalTagNumber.UTF8String));
        AssertInvalid(Encode(AccountSid, extraName: true));
    }

    /// <summary>Returns Windows' normalized form for accepted noncanonical SID strings.</summary>
    /// <param name="sid">The input spelling accepted by Windows.</param>
    /// <param name="expected">The normalized Windows SID string.</param>
    [TestMethod]
    [DataRow("BA", "S-1-5-32-544")]
    [DataRow("s-1-5-18", "S-1-5-18")]
    [DataRow("S-1-05-018", "S-1-5-18")]
    [DataRow("S-1-5-0x12", "S-1-5-18")]
    [DataRow("S-1-5-4294967296", "S-1-5-4294967295")]
    [DataRow("S-1-5-18446744073709551615", "S-1-5-4294967295")]
    [DataRow("S-1-5-18\0", "S-1-5-18")]
    public void NormalizesWindowsAcceptedSid(string sid, string expected)
    {
        Assert.AreEqual(expected, SidExtensionDecoder.Decode(Encode(sid)).Value);
    }

    /// <summary>Rejects SID values that Windows itself cannot parse.</summary>
    /// <param name="sid">The invalid textual SID.</param>
    [TestMethod]
    [DataRow("")]
    [DataRow("S-2-5-18")]
    [DataRow("S-1-5-")]
    [DataRow("S-1-281474976710656-1")]
    [DataRow("S-1-5\0-18")]
    [DataRow("S-1-5-\t18")]
    [DataRow("S-1-5-18\n")]
    [DataRow("S-1-5-18\u007F")]
    [DataRow("S-1-0x1000000000000-1")]
    [DataRow("S-1-5-1--2")]
    [DataRow("S-1-5-18x")]
    public void RejectsInvalidSid(string sid)
    {
        AssertInvalid(Encode(sid));
    }

    /// <summary>Rejects non-ASCII data and a SID exceeding Windows' subauthority limit.</summary>
    [TestMethod]
    public void RejectsInvalidSidBytes()
    {
        // "S-1-" followed by a byte outside ASCII must not be decoded using replacement characters.
        AssertInvalid(EncodeBytes([0x53, 0x2D, 0x31, 0x2D, 0xFF]));
        AssertInvalid(Encode("S-1-5" + string.Concat(Enumerable.Repeat("-1", MaximumSubAuthorityCount + 1))));
    }

    /// <summary>Asserts that invalid bytes produce the parser's documented exception.</summary>
    /// <param name="encoded">The invalid encoded extension.</param>
    private static void AssertInvalid(byte[] encoded)
    {
        Assert.ThrowsExactly<AsnContentException>(() => SidExtensionDecoder.Decode(encoded));
    }

    /// <summary>Creates DER test data with individually adjustable structure errors.</summary>
    /// <param name="sid">The SID text.</param>
    /// <param name="wrapped">Whether to emit the GeneralName wrapper.</param>
    /// <param name="oid">The OtherName type identifier.</param>
    /// <param name="extraField">Whether to append an invalid field.</param>
    /// <param name="explicitValue">Whether to include the required explicit tag.</param>
    /// <param name="valueTag">The universal tag for the encoded SID.</param>
    /// <param name="extraName">Whether to append an invalid second name.</param>
    /// <returns>The encoded extension bytes.</returns>
    private static byte[] Encode(string sid, bool wrapped = true,
        string oid = SidExtensionDecoder.ObjectSidOid, bool extraField = false, bool explicitValue = true,
        UniversalTagNumber valueTag = UniversalTagNumber.OctetString,
        bool extraName = false)
    {
        return EncodeBytes(Encoding.UTF8.GetBytes(sid), wrapped, oid, extraField, explicitValue, valueTag, extraName);
    }

    /// <summary>Writes the OtherName ASN.1 shape, optionally introducing a targeted defect.</summary>
    /// <param name="sid">Bytes to place in the value.</param>
    /// <param name="wrapped">Whether to emit the GeneralName wrapper.</param>
    /// <param name="oid">The OtherName type identifier.</param>
    /// <param name="extraField">Whether to append an invalid field.</param>
    /// <param name="explicitValue">Whether to include the required explicit tag.</param>
    /// <param name="valueTag">The universal tag for the encoded SID.</param>
    /// <param name="extraName">Whether to append an invalid second name.</param>
    /// <returns>The encoded extension bytes.</returns>
    private static byte[] EncodeBytes(byte[] sid, bool wrapped = true,
        string oid = SidExtensionDecoder.ObjectSidOid, bool extraField = false, bool explicitValue = true,
        UniversalTagNumber valueTag = UniversalTagNumber.OctetString,
        bool extraName = false)
    {
        // MS-WCCE 2.2.2.7.7.4 and RFC 5280, section 4.2.1.6:
        // SidExtension ::= SEQUENCE { otherName [0] IMPLICIT OtherName }
        // OtherName ::= SEQUENCE { type-id OBJECT IDENTIFIER,
        //                          value [0] EXPLICIT OCTET STRING }
        // The switches below deliberately violate exactly one part of this
        // structure. The unwrapped form is the standalone MS-WCCE OtherName.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        if (wrapped)
        {
            writer.PushSequence(ContextZero);
        }

        writer.WriteObjectIdentifier(oid);
        if (explicitValue)
        {
            writer.PushSequence(ContextZero);
        }

        if (valueTag == UniversalTagNumber.OctetString)
        {
            writer.WriteOctetString(sid);
        }
        else
        {
            writer.WriteCharacterString(valueTag, Encoding.UTF8.GetString(sid));
        }

        if (explicitValue)
        {
            writer.PopSequence(ContextZero);
        }

        if (extraField)
        {
            writer.WriteNull();
        }

        if (wrapped)
        {
            writer.PopSequence(ContextZero);
        }

        if (extraName)
        {
            writer.WriteNull();
        }

        writer.PopSequence();
        return writer.Encode();
    }
}
