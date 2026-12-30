# ServerGuard — منصة إدارة Windows Server

منصة واحدة لإدارة بيئة Windows Server 2022/2025: Domain و AD و GPO و File Server، داشبورد مراقبة، حماية متعددة الطبقات، ونسخ احتياطي مشفّر محلي + سحابي مع استعادة الكوارث.

## الحالة الحالية: الإصدار 1.27.0: كل المراحل (0 إلى 7) + نشاط المستخدمين + ضم الأجهزة + تحليل المواقع + MCP + سياسة المواقع + ربط الفروع (Sophos VPN / ZeroTier) + مركز البرامج + LAPS + تحديثات ويندوز + دخول وخروج الموظفين + استعادة كلمة المرور + DC ثاني/RODC + ربط الفروع بأي جهاز (Sophos، MikroTik، OPNsense، pfSense، FortiGate، WireGuard، شبكة داخلية) وأكتر من شبكة ZeroTier + تشفير BitLocker بمفاتيح في AD + فحص أمان الـ AD بدرجة وإصلاح + صلاحيات أدمن مؤقتة و Tiering + موافقة أدمن تاني + بوابة الموظفين والدعم الفني + SNMP و Sophos API والطابعات + تقارير مجدولة + مسؤولي الفروع + الشهادات وواي فاي 802.1X + سيرفر احتياطي + Microsoft 365 + قاعدة بيانات للسجلات + مراجعة الصلاحيات الدورية + التحكم في البرامج (WDAC) + معمل اختبار Hyper-V + حماية بيانات الدخول + حسابات الطُعم + طرق الهجوم + Sysmon و Wazuh + استلام تلقائي للسيرفر الاحتياطي + التوقيع الرقمي وجهة توقيع خاصة + SLA وقاعدة المعرفة + سجل الأصول (CMDB) + الموافقات من Telegram و Teams + أيقونة بوابة الطلبات على سطح المكتب + الوقت والتاريخ + الدعم عن بُعد + إيقاف تحديثات Windows وتثبيت اللي توافق عليه بس + تأكيد تنفيذ الأوامر على الأجهزة + قائمة جانبية مقسّمة وداشبورد أوضح + إيقاف تحديثات Windows من الـ Agent مع تأكيد من كل جهاز + صلاحيات لكل فولدر جوه المشاركة ومجلد خاص لكل مستخدم (Home Folder) + أكتر من حساب ZeroTier بتوكن لكل حساب + نوع كل تهديد وإزاي تتعامل معاه + أسماء التهديدات من الأجهزة والبرامج التقيلة وإصلاحات Windows بضغطة + مين فتح ملفات الطُعم ومن أنهي IP وجهاز والرد من السيرفر + أجهزة الشركة مبتتحظرش لوحدها لو يوزر غلط في كلمة السر + شيل التهديدات وعزل الأجهزة المصابة من البرنامج + طابعات كل فرع من سيرفر الطباعة + أزرار التهديدات في Telegram + متابعة لايف للأحداث في الداشبورد + تنبيه لو حد وقّف الـ Agent والجهاز شغال أو قفل الحماية + استرجاع الملفات بعد فيروس الفدية من آخر Backup سليم + أكواد تثبيت للفنيين + Reset وانضمام للأجهزة البعيدة + نقطة توزيع للفرع + تسطيب ويندوز جديد وانضمام + نسخ احتياطي لأجهزة الفروع ✅

| المكوّن | الوصف | الملف |
|---|---|---|
| PowerShell Executor | تنفيذ آمن ضد الـ injection (cmdlet + parameters فقط)، timeout، logging | `src/ServerGuard.Infrastructure/PowerShell/PowerShellExecutor.cs` |
| Key Vault | Master key مغلف بـ DPAPI + Recovery Key offline للطوارئ | `src/ServerGuard.Core/Crypto/KeyVault.cs` |
| Backup Cipher | AES-256-GCM لكل chunk، يكشف أي تعديل/إعادة ترتيب | `src/ServerGuard.Core/Crypto/BackupCipher.cs` |
| Audit Log | سجل hash-chained يكشف أي تلاعب | `src/ServerGuard.Core/Auditing/AuditEntry.cs` |
| Auth | Windows Auth (Kerberos/NTLM) + ربط مجموعات AD بأدوار + TOTP MFA + rate limiting | `src/ServerGuard.Api/Auth/` |
| Dashboard | React + MUI، عربي/English مع RTL، صفحة متابعة + سجل العمليات | `web/` |
| Domain | فحص المتطلبات، تثبيت AD DS/DNS، إنشاء Forest أو DC إضافي، تغيير اسم السيرفر وإعادة تشغيله (عمليات خلفية بسجل مباشر) | `src/ServerGuard.Core/Directory/DomainService.cs` |
| Directory | الأقسام (OUs) والمستخدمون (استيراد CSV) والمجموعات والأجهزة، مع حماية الحسابات المدمجة | `src/ServerGuard.Core/Directory/DirectoryService.cs` |
| Backup | أرشيف `.sgbak` (tar → brotli → AES-256-GCM لكل 4 MiB + manifest مشفّر)، مصادر: الإعدادات و AD و GPO و System State والمجلدات (VSS)، تحقق بعد كل نسخة، نسخ لأكثر من مكان، GFS، جدولة، استعادة في مجلد جديد | `src/ServerGuard.Core/Backup/`, `src/ServerGuard.Infrastructure/Backup/` |
| Group Policy | قائمة الـ GPOs وروابطها (من gPLink)، ربط/فرض/فك، تقرير HTML، 12 قالب جاهز (Set-GPRegistryValue)، سياسة كلمات المرور والقفل | `src/ServerGuard.Core/GroupPolicy/` |
| File Server | مشاركات SMB بصلاحيات NTFS آمنة (SIDs)، ABE وتشفير، المتصلون والملفات المفتوحة، حصص FSRM وحجب ملفات الفدية | `src/ServerGuard.Infrastructure/Files/` |
| Agent + Monitoring | `ServerGuard.Agent.exe` (خدمة على كل جهاز: مقاييس، Defender، برامج، أوامر ثابتة)، تنبيهات (Email/Telegram/Teams/Syslog)، داشبورد مباشر | `src/ServerGuard.Agent/`, `src/ServerGuard.Infrastructure/Agents/`, `Monitoring/` |
| Security | اكتشاف الهجمات من سجل الأمان (brute force, spray, Kerberoasting, admin groups, log clear)، حظر IP تلقائي، Defender + ASR، طُعم الفدية، مراقبة سلامة الملفات | `src/ServerGuard.Core/Security/ThreatDetection.cs`, `src/ServerGuard.Infrastructure/Security/` |
| Cloud | S3 (SigV4 + Object Lock) و Google Drive و Dropbox و OneDrive، رفع مستأنف مع تحقق، احتفاظ | `src/ServerGuard.Infrastructure/Cloud/` |
| Recovery | إعادة ربط المفتاح بمفتاح الاستعادة، اختبار استعادة أسبوعي، نسبة جاهزية 3-2-1-1-0، أوامر `ServerGuard.exe dr` | `src/ServerGuard.Infrastructure/Recovery/`, `src/ServerGuard.Api/Cli/DrCommands.cs` |
| User Activity | المواقع والتحميلات والملفات المفتوحة والمتغيرة من الوكيل، والوصول للمجلدات المشتركة (5145) واستعلامات DNS من السيرفر؛ مقفولة افتراضيًا، SuperAdmin فقط، كل بحث مُسجّل، احتفاظ 30 يوم | `src/ServerGuard.Agent/Activity/`, `src/ServerGuard.Infrastructure/Activity/` |
| Domain Join | `ServerGuard.Join.exe` (trimmed, ~12 MB): انضمام بدون اتصال (djoin) بدون كلمة مرور على الجهاز، أسماء حسب الفرع، OU لكل فرع، ZeroTier (Central أو controller خاص) مع موافقة من الداشبورد، DNS عبر NRPT، تثبيت الوكيل | `src/ServerGuard.Join/`, `src/ServerGuard.Infrastructure/Join/` |
| Insights (module) | تحليل المواقع: أكثر المواقع لكل مستخدم وللشركة، المواقع الجديدة، قائمة مسموح مقترحة | `src/ServerGuard.Insights/` |
| MCP (module) | خادم MCP (Streamable HTTP على `/mcp`) بمفاتيح API لها صلاحيات (read / manage / activity)، 16 أداة تعيد استخدام الخدمات الموجودة، كل إجراء مُسجّل | `src/ServerGuard.Mcp/` |
| WebFilter (module) | سياسة المواقع: حظر كل شيء ما عدا المسموح (للجميع / مجموعة AD / مستخدم بمدة)، استثناءات مؤقتة، صفحة طلبات للموظفين بموافقة الأدمن، وضع مراقبة يعرض ما سيُحظر؛ الوكيل يطبّقها على Edge/Chrome/Brave/Firefox لكل مستخدم | `src/ServerGuard.WebFilter/`, `src/ServerGuard.Agent/WebPolicy/` |
| Software (module) | مركز البرامج: نشر الـ Agent لكل أجهزة الدومين بسياسة Startup Script، كتالوج برامج MSI/EXE يُخصَّص لكل الأجهزة / OU / مجموعة أجهزة / مجموعة مستخدمين / أجهزة بالاسم والـ Agent يثبتها بصمت بعد التحقق من SHA-256، وتجهيز مشاركة Folder Redirection بصلاحيات صحيحة | `src/ServerGuard.Software/`, `src/ServerGuard.Agent/Software/` |
| Operations (module) | Windows LAPS (سياسة + عرض/تغيير الباسورد بتدقيق)، تقرير تحديثات ويندوز وتثبيتها عن بُعد بدون Restart تلقائي، دخول وخروج الموظفين بقوالب وظائف، استعادة كلمة المرور ذاتيًا بكود Authenticator، صحة الـ DCs والـ Replication والـ Sites (DC ثاني / RODC) | `src/ServerGuard.Operations/`, `src/ServerGuard.Agent/Updates/` |
| Windows PowerShell bridge | موديولات Windows PowerShell فقط (ServerManager و ADDSDeployment) تعمل في `powershell.exe` 5.1 منفصل بنفس نظام الـ parameters الآمن | `PowerShellExecutor.cs` |

الخطة الكاملة (Phases 1-7) في `docs/PLAN.md`.

## المتطلبات
- .NET SDK 10
- Node.js 22+

## التشغيل (Development)

```powershell
# 1) ربط حسابك بدور SuperAdmin (يُحفظ في user-secrets خارج المستودع)
dotnet user-secrets set "ServerGuard:RoleMappings:SuperAdmin:1" "$env:USERDOMAIN\$env:USERNAME" --project src/ServerGuard.Api

# 2) بناء الواجهة (تُنسخ إلى wwwroot الخاص بالـ API)
cd web; npm install; npm run build; cd ..

# 3) تشغيل الـ API
dotnet run --project src/ServerGuard.Api --launch-profile https
# افتح https://localhost:7180
```

للتطوير على الواجهة مع hot-reload: `cd web; npm run dev` (يعمل proxy لـ `/api` على المنفذ 7180).

> ملاحظة: اسم المجلد يحتوي `&`، وهذا يكسر ملفات `.cmd` الخاصة بـ npm على Windows؛ لذلك سكربتات `package.json` تستدعي `node` مباشرة.

## بناء حزمة التثبيت (Setup.exe)

```powershell
powershell -ExecutionPolicy Bypass -File deploy\Build-Package.ps1
```
ينتج في `artifacts\`: `ServerGuard-Setup-<version>.exe` (يحتاج Inno Setup 6 على جهاز البناء) و `ServerGuard-<version>-win-x64.zip`. دليل التثبيت على السيرفر: `deploy/INSTALL.md`.

البرنامج نفسه ملف واحد `ServerGuard.exe` (single-file, self-contained) يعمل كـ Windows Service ويدير نفسه:
`ServerGuard.exe service install|start|stop|restart|status|uninstall` و `ServerGuard.exe doctor`.

## الاختبارات

```powershell
dotnet test ServerGuard.slnx
```

## الأدوار (Roles)
تُربط في `appsettings.json` → `ServerGuard:RoleMappings` بمجموعات AD (مثال: `CONTOSO\SG-Helpdesk`):
`SuperAdmin`, `DirectoryOperator`, `Helpdesk`, `SecurityOperator`, `BackupOperator`, `Auditor`.

## ملاحظات أمنية للإنتاج
- `ServerGuard:Mfa:Required` يجب أن يبقى `true` (البرنامج يرفض التشغيل بدونه خارج Development).
- شغّل الخدمة بحساب **gMSA** واجعل صلاحيات `C:\ProgramData\ServerGuard` للحساب و SYSTEM فقط.
- اطبع **Recovery Key** واحفظه offline — بدونه لا يمكن قراءة النسخ الاحتياطية إذا فُقد السيرفر.

## الرخصة (License)

مفتوح المصدر برخصة **MIT**: تقدر تستخدمه وتعدّل عليه وتوزّعه بحرية، بشرط تسيب نص الرخصة مع النسخة. التفاصيل في ملف [LICENSE](LICENSE).

Open source under the [MIT License](LICENSE).
