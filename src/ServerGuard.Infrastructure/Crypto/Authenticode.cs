using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace ServerGuard.Infrastructure.Crypto;

/// <summary>The Authenticode signature embedded in an EXE/DLL, as Windows sees it.</summary>
/// <param name="Valid">WinVerifyTrust accepts it: intact file, trusted chain (revocation not checked, so it works offline).</param>
/// <param name="Problem">Why it is not valid (null when valid).</param>
/// <param name="TimestampUtc">When a timestamp server confirmed the signing time; without one the signature dies with the certificate.</param>
public sealed record AuthenticodeInfo(
    string File, bool Exists, bool Signed, bool Valid, string? Problem, string? Subject, string? Issuer, string? Thumbprint,
    DateTimeOffset? NotBefore, DateTimeOffset? NotAfter, DateTimeOffset? TimestampUtc, bool SelfSigned)
{
    public static AuthenticodeInfo Missing(string file) => new(file, false, false, false, "not found", null, null, null, null, null, null, false);
}

/// <summary>Reads and checks Authenticode signatures of PE files (EXE/DLL).</summary>
[SupportedOSPlatform("windows")]
public static class Authenticode
{
    private const ushort WinCertTypePkcsSignedData = 0x0002;

    /// <summary>The PKCS#7 signature from the PE certificate table, or null when the file carries none (pure: unit-tested).</summary>
    public static byte[]? ReadSignatureBlob(Stream pe)
    {
        Span<byte> head = stackalloc byte[0x40];
        if (!ReadAt(pe, 0, head) || head[0] != 'M' || head[1] != 'Z') return null;
        var peOffset = BitConverter.ToInt32(head[0x3C..]);
        Span<byte> nt = stackalloc byte[24 + 2];
        if (peOffset <= 0 || !ReadAt(pe, peOffset, nt) || nt[0] != 'P' || nt[1] != 'E' || nt[2] != 0 || nt[3] != 0) return null;
        var optional = peOffset + 24;
        var magic = BitConverter.ToUInt16(nt[24..]);
        long directories = magic switch { 0x10B => optional + 96, 0x20B => optional + 112, _ => -1 };
        if (directories < 0) return null;
        Span<byte> security = stackalloc byte[8]; // data directory 4: IMAGE_DIRECTORY_ENTRY_SECURITY (a file offset, not an RVA)
        if (!ReadAt(pe, directories + 4 * 8, security)) return null;
        var offset = BitConverter.ToUInt32(security);
        var size = BitConverter.ToUInt32(security[4..]);
        if (offset == 0 || size < 8 || offset + (long)size > pe.Length || size > 64 * 1024 * 1024) return null;
        Span<byte> win = stackalloc byte[8]; // WIN_CERTIFICATE: dwLength, wRevision, wCertificateType
        if (!ReadAt(pe, offset, win)) return null;
        var length = BitConverter.ToUInt32(win);
        if (BitConverter.ToUInt16(win[6..]) != WinCertTypePkcsSignedData || length < 8 || length > size) return null;
        var blob = new byte[length - 8];
        return ReadAt(pe, offset + 8, blob) ? blob : null;
    }

    /// <summary>Signer certificate and timestamp from a PKCS#7 Authenticode signature (pure: unit-tested).</summary>
    public static (X509Certificate2? Signer, DateTimeOffset? Timestamp) Decode(byte[] pkcs7)
    {
        var cms = new SignedCms();
        cms.Decode(pkcs7);
        if (cms.SignerInfos.Count == 0) return (null, null);
        var si = cms.SignerInfos[0];
        DateTimeOffset? stamp = null;
        foreach (var attr in si.UnsignedAttributes)
        {
            if (attr.Oid.Value != "1.3.6.1.4.1.311.3.3.1") continue; // RFC 3161 timestamp (what signtool /tr and Set-AuthenticodeSignature add)
            foreach (var v in attr.Values)
                if (Rfc3161TimestampToken.TryDecode(v.RawData, out var token, out _)) stamp = token.TokenInfo.Timestamp;
        }
        if (stamp is null)
            foreach (var counter in si.CounterSignerInfos) // legacy Authenticode timestamp (signtool /t)
                foreach (var attr in counter.SignedAttributes)
                    if (attr.Oid.Value == "1.2.840.113549.1.9.5")
                        foreach (var v in attr.Values) stamp = new Pkcs9SigningTime(v.RawData).SigningTime.ToUniversalTime();
        return (si.Certificate, stamp);
    }

    /// <summary>Everything about one file's signature.</summary>
    public static AuthenticodeInfo Inspect(string file)
    {
        if (!File.Exists(file)) return AuthenticodeInfo.Missing(file);
        byte[]? blob;
        using (var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) blob = ReadSignatureBlob(s);
        if (blob is null) return new(file, true, false, false, "not signed", null, null, null, null, null, null, false);
        X509Certificate2? cert;
        DateTimeOffset? stamp;
        try { (cert, stamp) = Decode(blob); }
        catch (CryptographicException ex) { return new(file, true, true, false, "damaged signature: " + ex.Message, null, null, null, null, null, null, false); }
        var verdict = Verify(file);
        using (cert)
            return new(file, true, true, verdict == 0, verdict == 0 ? null : Describe(verdict),
                cert?.Subject, cert?.Issuer, cert?.Thumbprint, cert?.NotBefore.ToUniversalTime(), cert?.NotAfter.ToUniversalTime(), stamp,
                cert is not null && cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData));
    }

    /// <summary>The common WinVerifyTrust results in words.</summary>
    public static string Describe(int result) => unchecked((uint)result) switch
    {
        0x800B0100 => "not signed",
        0x80096010 => "the file was changed after signing",
        0x800B0109 => "signed with a certificate whose root is not trusted on this machine",
        0x800B0101 => "the certificate had expired when the file was signed (no timestamp)",
        0x800B0111 => "the publisher is explicitly distrusted",
        0x80092026 or 0x800B010C => "the certificate was revoked",
        0x800B0110 => "the certificate is not for code signing",
        _ => $"signature not valid (0x{result:X8})",
    };

    /// <summary>WinVerifyTrust on the embedded signature: 0 = valid. Revocation is not checked so it works offline.</summary>
    public static int Verify(string file)
    {
        var info = new WINTRUST_FILE_INFO { cbStruct = Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = file };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(info, pFile, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = Marshal.SizeOf<WINTRUST_DATA>(), dwUIChoice = 2 /* WTD_UI_NONE */, fdwRevocationChecks = 0, dwUnionChoice = 1 /* WTD_CHOICE_FILE */,
                pFile = pFile, dwStateAction = 0, dwProvFlags = 0x80 /* WTD_REVOCATION_CHECK_NONE */,
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            return WinVerifyTrust(IntPtr.Zero, ref action, ref data);
        }
        finally { Marshal.FreeHGlobal(pFile); }
    }

    private static bool ReadAt(Stream s, long offset, Span<byte> buffer)
    {
        if (offset < 0 || offset + buffer.Length > s.Length) return false;
        s.Position = offset;
        s.ReadExactly(buffer);
        return true;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public int cbStruct;
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public int cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public int dwUIChoice;
        public int fdwRevocationChecks;
        public int dwUnionChoice;
        public IntPtr pFile;
        public int dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public int dwProvFlags;
        public int dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
}
