// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

namespace DSInternals.SidExtensionView;

using Windows.Win32;
using Windows.Win32.Security.Cryptography;

/// <summary>Certificate and message encodings accepted by Crypt32.</summary>
/// <remarks>The unsigned 32-bit representation preserves the native DWORD ABI.</remarks>
[Flags]
internal enum CertificateEncodingTypes : uint
{
    /// <summary>No certificate or message encoding is selected.</summary>
    None = 0,

    /// <summary>ASN.1-encoded X.509 data, as defined by X509_ASN_ENCODING.</summary>
    X509Asn = (uint)CERT_QUERY_ENCODING_TYPE.X509_ASN_ENCODING,

    /// <summary>ASN.1-encoded PKCS #7 data, as defined by PKCS_7_ASN_ENCODING.</summary>
    Pkcs7Asn = (uint)CERT_QUERY_ENCODING_TYPE.PKCS_7_ASN_ENCODING,

    /// <summary>Selects the certificate-encoding bits, excluding message-encoding flags.</summary>
    CertificateEncodingMask = PInvoke.CERT_ENCODING_TYPE_MASK,
}
