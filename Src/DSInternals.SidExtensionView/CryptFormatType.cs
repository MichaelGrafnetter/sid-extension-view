// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

namespace DSInternals.SidExtensionView;

/// <summary>Format-type values accepted by the SID extension formatter.</summary>
/// <remarks>The unsigned 32-bit representation preserves the native DWORD ABI.</remarks>
internal enum CryptFormatType : uint
{
    /// <summary>The reserved format type; callers must pass zero.</summary>
    Reserved = 0,
}
