using ServerGuard.Core.Software;

namespace ServerGuard.Agent.Install;

/// <summary>Every string of the "Install with ServerGuard" window, in Arabic and English.</summary>
public sealed record InstallTexts
{
    public bool RightToLeft { get; init; }
    public string Title { get; init; } = "";
    public string Checking { get; init; } = "";
    public string FileLabel { get; init; } = "";
    public string SignerLabel { get; init; } = "";
    public string NotSigned { get; init; } = "";
    public string Scanned { get; init; } = "";
    public string NotScanned { get; init; } = "";
    public string ThreatFound { get; init; } = "";
    public string CodeLabel { get; init; } = "";
    public string CodeHint { get; init; } = "";
    public string Install { get; init; } = "";
    public string Cancel { get; init; } = "";
    public string BelongsTo { get; init; } = "";
    public string Installing { get; init; } = "";
    public string FinishedExit { get; init; } = "";
    public string TimedOut { get; init; } = "";
    public string Done { get; init; } = "";
    public string Close { get; init; } = "";
    public string OverrideWarning { get; init; } = "";
    public string OverrideUnderstand { get; init; } = "";
    public string OverrideButton { get; init; } = "";
    public string PinSent { get; init; } = "";
    public string PinLabel { get; init; } = "";
    public string AgentMissing { get; init; } = "";

    private static readonly InstallTexts Ar = new()
    {
        RightToLeft = true,
        Title = "تثبيت عن طريق ServerGuard",
        Checking = "بنفحص الملف…",
        FileLabel = "الملف:",
        SignerLabel = "الناشر:",
        NotSigned = "⚠ الملف مش موقّع",
        Scanned = "✔ اتفحص بـ Defender ومفيهوش حاجة",
        NotScanned = "⚠ الملف ماتفحصش (Defender مش شغّال على الجهاز ده)",
        ThreatFound = "⛔ Defender لقى في الملف: {0}",
        CodeLabel = "كود التثبيت:",
        CodeHint = "اطلب الكود من بوت ServerGuard على Telegram: /install اسم-الجهاز",
        Install = "تثبيت",
        Cancel = "إلغاء",
        BelongsTo = "الكود ده باسم: {0}",
        Installing = "جاري التثبيت… كمّل خطوات البرنامج.",
        FinishedExit = "التثبيت خلص (كود الخروج {0}).",
        TimedOut = "التثبيت لسه شغّال بعد ساعتين.",
        Done = "خلّصت (الغِ الكود)",
        Close = "قفل",
        OverrideWarning = "تثبيت الملف ده ممكن يعدي الجهاز. اتأكد إنه برنامجك وإنك عارف مصدره.",
        OverrideUnderstand = "أنا فاهم وعايز أسطّبه برضه",
        OverrideButton = "سطّب برضه",
        PinSent = "اتبعتلك PIN على Telegram (صالح 5 دقايق).",
        PinLabel = "PIN:",
        AgentMissing = "خدمة ServerGuard Agent مش شغّالة على الجهاز ده.",
    };

    private static readonly InstallTexts En = new()
    {
        RightToLeft = false,
        Title = "Install with ServerGuard",
        Checking = "Checking the file…",
        FileLabel = "File:",
        SignerLabel = "Publisher:",
        NotSigned = "⚠ This file is not signed",
        Scanned = "✔ Scanned by Defender: nothing found",
        NotScanned = "⚠ This file was not scanned (Defender is not running on this PC)",
        ThreatFound = "⛔ Defender found: {0}",
        CodeLabel = "Install code:",
        CodeHint = "Get a code from the ServerGuard Telegram bot: /install device-name",
        Install = "Install",
        Cancel = "Cancel",
        BelongsTo = "This code belongs to: {0}",
        Installing = "Installing… follow the installer's steps.",
        FinishedExit = "The install finished (exit code {0}).",
        TimedOut = "The install is still running after 2 hours.",
        Done = "Done (end the code)",
        Close = "Close",
        OverrideWarning = "Installing this file can infect the PC. Make sure it is your program and you know where it came from.",
        OverrideUnderstand = "I understand and want to install it anyway",
        OverrideButton = "Install anyway",
        PinSent = "A PIN was sent to your Telegram (valid 5 minutes).",
        PinLabel = "PIN:",
        AgentMissing = "The ServerGuard Agent service is not running on this PC.",
    };

    public static InstallTexts For(bool arabic) => arabic ? Ar : En;

    public static string Reason(string reason, bool arabic) => (reason, arabic) switch
    {
        (InstallReasons.Wrong, true) => "الكود غلط، أو اتعمل كود أحدث للجهاز ده.",
        (InstallReasons.Wrong, false) => "Wrong code, or a newer code was made for this PC.",
        (InstallReasons.Expired, true) => "الكود انتهى (15 دقيقة). اطلب كود جديد.",
        (InstallReasons.Expired, false) => "The code expired (15 minutes). Get a new one.",
        (InstallReasons.Blocked, true) => "اتكتب كود غلط 5 مرات: استنى 15 دقيقة.",
        (InstallReasons.Blocked, false) => "5 wrong codes: wait 15 minutes.",
        (InstallReasons.NotAllowed, true) => "صلاحياتك ما تسمحش بالتثبيت على الجهاز ده.",
        (InstallReasons.NotAllowed, false) => "Your roles do not allow installs on this device.",
        (InstallReasons.OverrideNeeded, true) => "Defender لقى حاجة في الملف: محتاج تخطّي.",
        (InstallReasons.OverrideNeeded, false) => "Defender found something: an override is needed.",
        (InstallReasons.OverrideNotAllowed, true) => "تخطّي الأنتي فيروس للـ SuperAdmin بس.",
        (InstallReasons.OverrideNotAllowed, false) => "Only a SuperAdmin can override the antivirus.",
        (InstallReasons.BadPin, true) => "الـ PIN غلط أو انتهى أو اتستخدم.",
        (InstallReasons.BadPin, false) => "Wrong, expired or already used PIN.",
        (InstallReasons.Unreachable, true) => "مش قادر أوصل لسيرفر ServerGuard دلوقتي.",
        (InstallReasons.Unreachable, false) => "Cannot reach the ServerGuard server right now.",
        (InstallReasons.NoTelegram, true) => "مفيش Telegram مربوط يتبعتله الـ PIN.",
        (InstallReasons.NoTelegram, false) => "No linked Telegram to send the PIN to.",
        ("badRequest", true) => "الطلب ناقص: افتح النافذة من الأول.",
        ("badRequest", false) => "Incomplete request: open the window again.",
        ("badSession", true) => "مينفعش التثبيت من الجلسة دي.",
        ("badSession", false) => "Installs cannot be started from this session.",
        (_, true) => "حصلت مشكلة.",
        _ => "Something went wrong.",
    };
}
