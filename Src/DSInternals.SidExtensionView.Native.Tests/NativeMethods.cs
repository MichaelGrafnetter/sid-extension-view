// Copyright (c) 2026 Michael Grafnetter.
// Licensed under the MIT License.

namespace DSInternals.SidExtensionView.Native.Tests;

using System.Runtime.InteropServices;

/// <summary>Provides the native declarations needed by the Pester tests.</summary>
public static class NativeMethods
{
    /// <summary>Represents CryptFormatObject's Stdcall ABI, including its optional pointers.</summary>
    /// <param name="encoding">Certificate and message encoding flags.</param>
    /// <param name="formatType">Reserved; zero.</param>
    /// <param name="flags">String-format flags.</param>
    /// <param name="formatStruct">Reserved; null.</param>
    /// <param name="oid">Null-terminated ANSI extension OID.</param>
    /// <param name="encoded">DER extension value.</param>
    /// <param name="encodedSize">Input byte count.</param>
    /// <param name="output">Optional UTF-16 output buffer.</param>
    /// <param name="outputSize">Optional pointer to the output byte count.</param>
    /// <returns>Win32 TRUE on success.</returns>
    [UnmanagedFunctionPointer(CallingConvention.StdCall, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public delegate bool FormatCallback(uint encoding, uint formatType, uint flags, nint formatStruct,
        nint oid, nint encoded, uint encodedSize, nint output, nint outputSize);

    /// <summary>Looks up a loaded module without increasing its reference count.</summary>
    /// <param name="path">Full module path, using Windows directory separators.</param>
    /// <returns>The borrowed module handle, or null if the DLL is not loaded.</returns>
    [DllImport("kernel32.dll", EntryPoint = "GetModuleHandleW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern nint GetModuleHandle(string path);
}
