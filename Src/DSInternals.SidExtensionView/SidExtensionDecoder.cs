// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

namespace DSInternals.SidExtensionView;

using System.Formats.Asn1;
using System.Security.Principal;
using System.Text;
using Windows.Win32;

/// <summary>Decodes the Active Directory certificate SID extension defined by MS-WCCE.</summary>
public static class SidExtensionDecoder
{
    /// <summary>The szOID_NTDS_CA_SECURITY_EXT certificate extension identifier.</summary>
    public const string ExtensionOid = PInvoke.szOID_NTDS_CA_SECURITY_EXT;

    /// <summary>The szOID_NTDS_OBJECTSID identifier inside the extension.</summary>
    public const string ObjectSidOid = PInvoke.szOID_NTDS_OBJECTSID;

    /// <summary>Bounds untrusted DER input well above the largest canonical textual SID.</summary>
    public const int MaximumEncodedLength = 4096;

    /// <summary>Constructed context-specific tag zero, used for both OtherName wrappers.</summary>
    private static readonly Asn1Tag ContextZero = new(TagClass.ContextSpecific, 0, true);

    /// <summary>Reads one complete DER-encoded SID extension and returns the Windows SID.</summary>
    /// <param name="encoded">The extension value, without the certificate's outer OCTET STRING.</param>
    /// <returns>The parsed Windows SID.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="encoded"/> is null.</exception>
    /// <exception cref="AsnContentException">The DER structure or SID is invalid.</exception>
    public static SecurityIdentifier Decode(byte[] encoded)
    {
        ArgumentNullException.ThrowIfNull(encoded);
        return Decode(encoded.AsSpan());
    }

    /// <summary>Reads one complete DER-encoded SID extension without copying its input.</summary>
    /// <param name="encoded">The extension value, without the certificate's outer OCTET STRING.</param>
    /// <returns>The parsed Windows SID.</returns>
    /// <exception cref="AsnContentException">The DER structure or SID is invalid.</exception>
    public static SecurityIdentifier Decode(ReadOnlySpan<byte> encoded)
    {
        if (encoded.IsEmpty || encoded.Length > MaximumEncodedLength)
        {
            throw new AsnContentException("The SID extension length is invalid.");
        }

        // MS-WCCE 2.2.2.7.7.4 and RFC 5280, section 4.2.1.6:
        // SidExtension ::= SEQUENCE { otherName [0] IMPLICIT OtherName }
        // OtherName ::= SEQUENCE {
        //     type-id OBJECT IDENTIFIER, -- szOID_NTDS_OBJECTSID
        //     value   [0] EXPLICIT OCTET STRING -- ASCII SID
        // }
        // AD CS emits the GeneralName [0] wrapper. Also accept the standalone
        // OtherName SEQUENCE described by MS-WCCE. No extra names are accepted.
        ReadOnlySpan<byte> sequence = ReadSequence(encoded);
        ReadOnlySpan<byte> otherName = !sequence.IsEmpty && Asn1Tag.Decode(sequence, out _).HasSameClassAndValue(ContextZero)
            ? ReadSequence(sequence, ContextZero)
            : sequence;
        return ReadOtherName(otherName);
    }

    /// <summary>Returns the content of one complete DER sequence without allocating a reader.</summary>
    /// <param name="encoded">The complete encoded sequence.</param>
    /// <param name="expectedTag">The required tag, or null for a universal SEQUENCE.</param>
    /// <returns>A slice of the input containing the sequence's fields.</returns>
    /// <exception cref="AsnContentException">The sequence is malformed or has trailing data.</exception>
    private static ReadOnlySpan<byte> ReadSequence(ReadOnlySpan<byte> encoded, Asn1Tag? expectedTag = null)
    {
        AsnDecoder.ReadSequence(encoded, AsnEncodingRules.DER,
            out int offset, out int length, out int consumed, expectedTag);
        if (consumed != encoded.Length)
        {
            throw new AsnContentException("The SID extension contains trailing data.");
        }

        return encoded.Slice(offset, length);
    }

    /// <summary>Reads the fields of the already-unwrapped OtherName sequence.</summary>
    /// <param name="otherName">The complete DER content of the OtherName sequence.</param>
    /// <returns>The parsed Windows SID contained in the name.</returns>
    private static SecurityIdentifier ReadOtherName(ReadOnlySpan<byte> otherName)
    {
        // OtherName ::= SEQUENCE {
        //     type-id OBJECT IDENTIFIER (1.3.6.1.4.1.311.25.2.1),
        //     value [0] EXPLICIT OCTET STRING
        // }
        // EXPLICIT tagging retains the inner universal OCTET STRING tag.
        if (AsnDecoder.ReadObjectIdentifier(otherName, AsnEncodingRules.DER, out int consumed) != ObjectSidOid)
        {
            throw new AsnContentException("The OtherName does not contain an object SID.");
        }

        ReadOnlySpan<byte> value = ReadSequence(otherName[consumed..], ContextZero);
        if (!AsnDecoder.TryReadPrimitiveOctetString(value, AsnEncodingRules.DER,
            out ReadOnlySpan<byte> sidBytes, out consumed) || consumed != value.Length)
        {
            throw new AsnContentException("The SID value must be one DER OCTET STRING.");
        }

        return ReadSid(sidBytes);
    }

    /// <summary>Decodes the ASCII value and delegates SID syntax validation to Windows.</summary>
    /// <param name="bytes">The contents of the OtherName OCTET STRING.</param>
    /// <returns>The parsed Windows SID.</returns>
    /// <exception cref="AsnContentException">The value is not ASCII or Windows rejects the SID.</exception>
    private static SecurityIdentifier ReadSid(ReadOnlySpan<byte> bytes)
    {
        // Avoid silently replacing non-ASCII bytes with '?'. All SID syntax,
        // including aliases and alternate numeric forms, is handled by Windows.
        if (!Ascii.IsValid(bytes))
        {
            throw new AsnContentException("The SID must contain ASCII text.");
        }

        try
        {
            return new SecurityIdentifier(Encoding.ASCII.GetString(bytes));
        }
        catch (ArgumentException exception)
        {
            throw new AsnContentException("The SID string is invalid.", exception);
        }
    }
}
