using System.Security;

namespace ServerGuard.Core.Execution;

/// <summary>A credential parameter value; the executor turns it into a PSCredential.</summary>
public sealed record PsCredentialValue(string UserName, SecureString Password)
{
    public override string ToString() => $"{UserName} (credential)";
}

public static class Secure
{
    public static SecureString From(string value)
    {
        var s = new SecureString();
        foreach (var c in value) s.AppendChar(c);
        s.MakeReadOnly();
        return s;
    }
}
