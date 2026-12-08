// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

namespace DSInternals.SidExtensionView;

using Windows.Win32;

/// <summary>String-formatting options passed to CryptFormatObject and its callbacks.</summary>
/// <remarks>The unsigned 32-bit representation preserves the native DWORD ABI.</remarks>
[Flags]
internal enum CryptFormatStringOptions : uint
{
    /// <summary>Uses the default single-line representation.</summary>
    None = 0,

    /// <summary>Requests multiline output, as defined by CRYPT_FORMAT_STR_MULTI_LINE.</summary>
    MultiLine = PInvoke.CRYPT_FORMAT_STR_MULTI_LINE,

    /// <summary>Disables Crypt32's hexadecimal fallback, as defined by CRYPT_FORMAT_STR_NO_HEX.</summary>
    NoHex = PInvoke.CRYPT_FORMAT_STR_NO_HEX,
}
