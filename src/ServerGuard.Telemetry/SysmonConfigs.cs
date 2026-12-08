using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace ServerGuard.Telemetry;

/// <summary>The built-in Sysmon configuration and the checks on a custom one.</summary>
public static class SysmonConfigs
{
    public const int MaxCustomBytes = 2 * 1024 * 1024;

    /// <summary>
    /// ServerGuard baseline: every process start (with hashes), lsass access, remote threads, unsigned/non-Microsoft
    /// drivers, autorun registry keys and startup-folder files, network connections of the programs attackers abuse,
    /// WMI persistence and process tampering. Image loads, DNS and file deletes are off to keep the log small.
    /// </summary>
    public const string Baseline = """
        <Sysmon schemaversion="4.90">
          <!-- ServerGuard baseline Sysmon configuration -->
          <HashAlgorithms>SHA256,IMPHASH</HashAlgorithms>
          <CheckRevocation>False</CheckRevocation>
          <EventFiltering>
            <RuleGroup name="" groupRelation="or">
              <ProcessCreate onmatch="exclude" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <ProcessTerminate onmatch="include" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <NetworkConnect onmatch="include">
                <Image condition="end with">\powershell.exe</Image>
                <Image condition="end with">\pwsh.exe</Image>
                <Image condition="end with">\cmd.exe</Image>
                <Image condition="end with">\rundll32.exe</Image>
                <Image condition="end with">\regsvr32.exe</Image>
                <Image condition="end with">\mshta.exe</Image>
                <Image condition="end with">\certutil.exe</Image>
                <Image condition="end with">\bitsadmin.exe</Image>
                <Image condition="end with">\wscript.exe</Image>
                <Image condition="end with">\cscript.exe</Image>
                <Image condition="end with">\msbuild.exe</Image>
                <Image condition="end with">\installutil.exe</Image>
                <Image condition="end with">\psexesvc.exe</Image>
                <DestinationPort condition="is">3389</DestinationPort>
                <DestinationPort condition="is">5985</DestinationPort>
                <DestinationPort condition="is">5986</DestinationPort>
                <DestinationPort condition="is">4444</DestinationPort>
              </NetworkConnect>
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <DriverLoad onmatch="exclude">
                <Signature condition="is">Microsoft Windows</Signature>
              </DriverLoad>
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <ImageLoad onmatch="include" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <CreateRemoteThread onmatch="exclude" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <RawAccessRead onmatch="include" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <ProcessAccess onmatch="include">
                <TargetImage condition="end with">\lsass.exe</TargetImage>
              </ProcessAccess>
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <FileCreate onmatch="include">
                <TargetFilename condition="contains">\Start Menu\Programs\Startup\</TargetFilename>
                <TargetFilename condition="contains">\Windows\System32\Tasks\</TargetFilename>
                <TargetFilename condition="contains">\Windows\Tasks\</TargetFilename>
                <TargetFilename condition="end with">.hta</TargetFilename>
                <TargetFilename condition="end with">.ps1</TargetFilename>
                <TargetFilename condition="end with">.vbs</TargetFilename>
                <TargetFilename condition="end with">.lnk</TargetFilename>
                <TargetFilename condition="end with">.dmp</TargetFilename>
              </FileCreate>
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <RegistryEvent onmatch="include">
                <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
                <TargetObject condition="contains">\CurrentVersion\Policies\Explorer\Run</TargetObject>
                <TargetObject condition="contains">\CurrentVersion\Winlogon\</TargetObject>
                <TargetObject condition="contains">\Image File Execution Options\</TargetObject>
                <TargetObject condition="contains">\Control\Lsa\</TargetObject>
                <TargetObject condition="contains">\SecurityProviders\WDigest\</TargetObject>
                <TargetObject condition="end with">\ImagePath</TargetObject>
                <TargetObject condition="contains">\Windows Defender\Exclusions\</TargetObject>
              </RegistryEvent>
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <FileCreateStreamHash onmatch="include" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <PipeEvent onmatch="include" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <WmiEvent onmatch="exclude" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <DnsQuery onmatch="include" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <FileDelete onmatch="include" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <ClipboardChange onmatch="include" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <ProcessTampering onmatch="exclude" />
            </RuleGroup>
            <RuleGroup name="" groupRelation="or">
              <FileDeleteDetected onmatch="include" />
            </RuleGroup>
          </EventFiltering>
        </Sysmon>
        """;

    public static string Sha256(string xml) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(xml)));

    /// <summary>Checks a pasted configuration: well-formed XML, a &lt;Sysmon schemaversion="..."&gt; root, no DTD, not too big.</summary>
    public static void Validate(string xml)
    {
        if (string.IsNullOrWhiteSpace(xml)) throw new ArgumentException("The Sysmon configuration is empty.");
        if (Encoding.UTF8.GetByteCount(xml) > MaxCustomBytes) throw new ArgumentException("The Sysmon configuration is larger than 2 MB.");
        XDocument doc;
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            doc = XDocument.Load(reader);
        }
        catch (XmlException ex) { throw new ArgumentException($"The Sysmon configuration is not valid XML: {ex.Message}"); }
        if (doc.Root is not { Name.LocalName: "Sysmon" } root) throw new ArgumentException("The configuration must start with <Sysmon schemaversion=\"...\">.");
        if (root.Attribute("schemaversion") is null) throw new ArgumentException("The <Sysmon> element needs a schemaversion attribute.");
    }

    /// <summary>Which detection event types a configuration leaves out (so the page can warn that some rules will not fire).</summary>
    public static IReadOnlyList<string> MissingForDetection(string xml)
    {
        var missing = new List<string>();
        try
        {
            var doc = XDocument.Parse(xml);
            bool Logs(string element)
            {
                var all = doc.Descendants().Where(e => e.Name.LocalName == element).ToList();
                // onmatch="exclude" logs everything not excluded; onmatch="include" logs only what it lists.
                return all.Count > 0 && all.Any(e => (string?)e.Attribute("onmatch") == "exclude" || e.HasElements);
            }
            foreach (var (el, label) in new[] { ("ProcessCreate", "process start (1)"), ("ProcessAccess", "lsass access (10)"), ("CreateRemoteThread", "remote thread (8)"), ("DriverLoad", "driver load (6)") })
                if (!Logs(el)) missing.Add(label);
        }
        catch (XmlException) { }
        return missing;
    }
}
