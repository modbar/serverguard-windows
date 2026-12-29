using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using ServerGuard.Core.Software;

namespace ServerGuard.Agent.Install;

/// <summary>
/// "Install with ServerGuard" (the agent exe started by Explorer as the signed-in user, no admin rights): shows the file,
/// its signer and scan result, takes the technician's code and asks the agent service to run the file.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class InstallDialog : Form
{
    [DllImport("kernel32.dll")]
    private static extern ushort GetUserDefaultUILanguage();

    public static int Run(string[] args)
    {
        var path = args.Length > 1 ? args[1] : null;
        var code = 0;
        var t = new Thread(() =>
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using var f = new InstallDialog(path, (GetUserDefaultUILanguage() & 0x3FF) == 0x01);
            Application.Run(f);
            code = f._exit;
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join();
        return code;
    }

    private readonly string? _path;
    private readonly bool _arabic;
    private readonly InstallTexts _t;
    private StagedFile? _file;
    private string? _code;
    private int _exit = 1;

    private readonly Label _status = new() { AutoSize = true, MaximumSize = new Size(460, 0) };
    private readonly Label _fileInfo = new() { AutoSize = true, MaximumSize = new Size(460, 0) };
    private readonly Label _scan = new() { AutoSize = true, MaximumSize = new Size(460, 0) };
    private readonly Label _codeLabel = new() { AutoSize = true };
    private readonly TextBox _codeBox = new() { Width = 160, MaxLength = 7, Font = new Font(FontFamily.GenericMonospace, 14) };
    private readonly Label _hint = new() { AutoSize = true, MaximumSize = new Size(460, 0), ForeColor = SystemColors.GrayText };
    private readonly Panel _danger = new() { AutoSize = true, BackColor = Color.MistyRose, Padding = new Padding(8), Visible = false };
    private readonly Label _dangerText = new() { AutoSize = true, MaximumSize = new Size(440, 0), ForeColor = Color.DarkRed };
    private readonly CheckBox _understand = new() { AutoSize = true };
    private readonly Label _pinLabel = new() { AutoSize = true, Visible = false };
    private readonly TextBox _pinBox = new() { Width = 160, MaxLength = 7, Visible = false, Font = new Font(FontFamily.GenericMonospace, 14) };
    private readonly Button _install = new() { AutoSize = true };
    private readonly Button _override = new() { AutoSize = true, Visible = false };
    private readonly Button _done = new() { AutoSize = true, Visible = false };
    private readonly Button _close = new() { AutoSize = true };

    private InstallDialog(string? path, bool arabic)
    {
        _path = path;
        _arabic = arabic;
        _t = InstallTexts.For(arabic);
        Text = _t.Title;
        if (Environment.ProcessPath is { } exe) Icon = Icon.ExtractAssociatedIcon(exe);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Font = new Font("Segoe UI", 10);
        TopMost = true;
        if (arabic)
        {
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
        }

        _codeLabel.Text = _t.CodeLabel;
        _hint.Text = _t.CodeHint;
        _understand.Text = _t.OverrideUnderstand;
        _pinLabel.Text = _t.PinLabel;
        _install.Text = _t.Install;
        _override.Text = _t.OverrideButton;
        _done.Text = _t.Done;
        _close.Text = _t.Cancel;
        _install.Enabled = false;
        _override.Enabled = false;

        var dangerFlow = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true };
        dangerFlow.Controls.AddRange([_dangerText, _understand]);
        _danger.Controls.Add(dangerFlow);

        var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, AutoSize = true };
        buttons.Controls.AddRange([_install, _override, _done, _close]);
        var codeRow = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, AutoSize = true };
        codeRow.Controls.AddRange([_codeLabel, _codeBox, _pinLabel, _pinBox]);

        var root = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, Padding = new Padding(16), WrapContents = false };
        root.Controls.AddRange([_status, _fileInfo, _scan, _danger, codeRow, _hint, buttons]);
        Controls.Add(root);
        AcceptButton = _install;
        CancelButton = _close;

        _codeBox.TextChanged += (_, _) => _install.Enabled = _file is not null && InstallRules.Digits(_codeBox.Text).Length == 6;
        _understand.CheckedChanged += (_, _) => _override.Enabled = _understand.Checked;
        _install.Click += async (_, _) => await InstallAsync();
        _override.Click += async (_, _) => await OverrideAsync();
        _done.Click += async (_, _) => await DoneAsync();
        FormClosing += (_, _) =>
        {
            // Closing the window any way ends the code, not only Done (otherwise it stays usable for another install).
            if (_code is { } c && !_revoked)
            {
                _revoked = true;
                Task.Run(() => AskAsync(new InstallPipeRequest(InstallPipeActions.Done, null, null, c, null), _ => Task.CompletedTask)).Wait(TimeSpan.FromSeconds(5));
            }
        };
        _close.Click += (_, _) => Close();
        Shown += async (_, _) => await InspectAsync();
    }

    // ---------------- talking to the agent service ----------------

    /// <summary>Sends one request; calls onReply for each line until the agent closes the connection.</summary>
    private static async Task<bool> AskAsync(InstallPipeRequest req, Func<InstallPipeReply, Task> onReply)
    {
        try
        {
            await using var pipe = new NamedPipeClientStream(".", InstallPipeProtocol.PipeName, PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
            await pipe.ConnectAsync(3000);
            if (SessionLauncher.ServerSession(pipe.SafePipeHandle) != 0) return false; // not the ServerGuard service
            using var reader = new StreamReader(pipe, Encoding.UTF8, false, 4096, leaveOpen: true);
            await using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true);
            await writer.WriteLineAsync(InstallPipeProtocol.Write(req));
            await writer.FlushAsync();
            while (await reader.ReadLineAsync() is { } line)
                if (InstallPipeProtocol.ReadReply(line) is { } reply) await onReply(reply);
            return true;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException) { return false; }
    }

    private void Fail(string text, bool error = true)
    {
        _status.Text = text;
        _status.ForeColor = error ? Color.DarkRed : SystemColors.ControlText;
    }

    private string ReasonText(InstallPipeReply r) =>
        r.State == InstallPipeStates.Error ? r.Reason ?? InstallTexts.Reason("", _arabic) : InstallTexts.Reason(r.Reason ?? "", _arabic);

    private async Task InspectAsync()
    {
        if (_path is null) { Fail(InstallTexts.Reason("badRequest", _arabic)); return; }
        Fail(_t.Checking, false);
        var ok = await AskAsync(new InstallPipeRequest(InstallPipeActions.Inspect, _path, null, null, null), r =>
        {
            if (r.State == InstallPipeStates.Inspected && r.File is { } f) ShowFile(f);
            else Fail(ReasonText(r));
            return Task.CompletedTask;
        });
        if (!ok) Fail(_t.AgentMissing);
    }

    private void ShowFile(StagedFile f)
    {
        _file = f;
        _status.Text = "";
        _fileInfo.Text = $"{_t.FileLabel} {f.FileName}  ({f.Size / 1024.0 / 1024.0:0.0} MB)\n{_t.SignerLabel} {f.Signer ?? _t.NotSigned}\nSHA-256: {f.Sha256}";
        _fileInfo.ForeColor = f.Signer is null ? Color.DarkOrange : SystemColors.ControlText;
        switch (f.Scan)
        {
            case ScanOutcomes.Clean:
                _scan.Text = _t.Scanned;
                _scan.ForeColor = Color.DarkGreen;
                break;
            case ScanOutcomes.Detected:
                _scan.Text = string.Format(System.Globalization.CultureInfo.InvariantCulture, _t.ThreatFound, f.Threat);
                _scan.ForeColor = Color.DarkRed;
                break;
            default:
                _scan.Text = _t.NotScanned;
                _scan.ForeColor = Color.DarkOrange;
                break;
        }
        _codeBox.Focus();
    }

    private async Task InstallAsync()
    {
        if (_file is null) return;
        _code = InstallRules.Digits(_codeBox.Text);
        var pin = _pinBox.Visible ? InstallRules.Digits(_pinBox.Text) : null;
        _install.Enabled = _override.Enabled = false;
        _codeBox.ReadOnly = _pinBox.ReadOnly = true;
        Fail(_t.Checking, false);
        var ok = await AskAsync(new InstallPipeRequest(InstallPipeActions.Install, null, _file.Id, _code, pin), r =>
        {
            switch (r.State)
            {
                case InstallPipeStates.NeedsOverride:
                    _status.Text = "";
                    _danger.Visible = true;
                    _dangerText.Text = $"{string.Format(System.Globalization.CultureInfo.InvariantCulture, _t.ThreatFound, _file.Threat)}\n{_file.FileName}\nSHA-256: {_file.Sha256}\n{_t.SignerLabel} {_file.Signer ?? _t.NotSigned}\n\n{_t.OverrideWarning}";
                    _override.Visible = true;
                    _override.Enabled = _understand.Checked;
                    _codeBox.ReadOnly = false;
                    break;
                case InstallPipeStates.Started:
                    Fail(string.Format(System.Globalization.CultureInfo.InvariantCulture, _t.BelongsTo, r.IssuedTo) + "\n" + _t.Installing, false);
                    _danger.Visible = false;
                    _override.Visible = false;
                    break;
                case InstallPipeStates.Finished:
                    Fail(string.Format(System.Globalization.CultureInfo.InvariantCulture, _t.BelongsTo, r.IssuedTo) + "\n" +
                        (r.ExitCode is { } e ? string.Format(System.Globalization.CultureInfo.InvariantCulture, _t.FinishedExit, e) : _t.TimedOut), false);
                    _exit = r.ExitCode ?? 1;
                    _done.Visible = true;
                    _install.Visible = false;
                    _close.Text = _t.Close;
                    break;
                default:
                    Fail(ReasonText(r));
                    _codeBox.ReadOnly = _pinBox.ReadOnly = false;
                    _install.Enabled = true;
                    break;
            }
            return Task.CompletedTask;
        });
        if (!ok) Fail(_t.AgentMissing);
    }

    private async Task OverrideAsync()
    {
        if (_file is null) return;
        _code = InstallRules.Digits(_codeBox.Text);
        _override.Enabled = false;
        var ok = await AskAsync(new InstallPipeRequest(InstallPipeActions.Override, null, _file.Id, _code, null), r =>
        {
            if (r.State == InstallPipeStates.PinSent)
            {
                Fail(_t.PinSent, false);
                _pinLabel.Visible = _pinBox.Visible = true;
                _pinBox.ReadOnly = false;
                _pinBox.Focus();
                _override.Visible = false;
                _install.Text = _t.OverrideButton;
                _install.Enabled = true;
            }
            else
            {
                Fail(ReasonText(r));
                _override.Enabled = _understand.Checked;
            }
            return Task.CompletedTask;
        });
        if (!ok) Fail(_t.AgentMissing);
    }

    private bool _revoked;

    private async Task DoneAsync()
    {
        _revoked = true;
        if (_code is not null) await AskAsync(new InstallPipeRequest(InstallPipeActions.Done, null, null, _code, null), _ => Task.CompletedTask);
        Close();
    }
}
