using ServerGuard.Core.Directory;

namespace ServerGuard.Core.Agents;

/// <summary>Files and commands IT uses to reach a computer (pure, unit-tested).</summary>
public static class RemoteFiles
{
    /// <summary>A .rdp file that opens a Remote Desktop session to the computer.</summary>
    public static string Rdp(string computer) =>
        $"full address:s:{DirectoryValidation.ComputerName(computer)}\r\nprompt for credentials:i:1\r\nadministrative session:i:0\r\nscreen mode id:i:2\r\nuse multimon:i:0\r\nredirectclipboard:i:1\r\n";

    /// <summary>Offers Remote Assistance to the signed-in user of the computer (they are asked to accept).</summary>
    public static string OfferAssistance(string computer) => $"msra /offerra {DirectoryValidation.ComputerName(computer)}";
}
