# خطة: منصة إدارة Windows Server المتكاملة ("ServerGuard")

## Context
المجلد `E:\WinServer(DN&AD)` فارغ — مشروع جديد بالكامل. المطلوب منصة واحدة تدير بيئة Windows Server 2022/2025 (+200 مستخدم) من A إلى Z: إنشاء الدومين و AD و GPO و File Server، داشبورد مراقبة، تحكم بالصلاحيات والأجهزة، إدارة Microsoft Defender، طبقات حماية خلف Sophos، نسخ احتياطي مجدول ومشفّر محلي + سحابي، واستعادة سريعة عند انهيار السيرفر.
قرارات المستخدم: **Web Dashboard + أداة Desktop للطوارئ**، **Defender** كمحرك حماية، واجهة **عربي + English (RTL)**.

## ملاحظات هندسية صريحة (قبل البدء)
- **"Firewall خلف Sophos"**: البرنامج لن يكون Network Firewall حقيقي (هذا دور Sophos). سيكون **Host-based defense layer**: إدارة Windows Defender Firewall مركزيًا + كشف هجمات (Brute-force / Password spray / Lateral movement) + حظر تلقائي + مراقبة سلامة الملفات + كشف Ransomware. هذا هو التصميم الصحيح (Defense in Depth).
- **"القارئ الوحيد للنسخ هو البرنامج"**: تشفير AES-256-GCM بمفاتيح محفوظة عبر DPAPI-NG/TPM. **لكن** لو ضاع السيرفر والمفتاح معه = ضياع كل النسخ. لذلك إلزامي: **Recovery Key** يُطبع/يُحفظ offline عند الإعداد (Key Escrow) — وأداة DR تقرأ النسخ به فقط.
- **Google Drive / Dropbox لا تدعم Immutability** — فيروس يصل لصلاحيات الرفع يقدر يمسح النسخ. نضيف **S3-compatible مع Object Lock** (Wasabi / Backblaze B2 / AWS S3) كوجهة "غير قابلة للحذف". التشفير قبل الرفع يمنع قراءة/إصابة المحتوى، والـ Object Lock يمنع الحذف/التعديل.
- **+200 مستخدم ⇒ Domain Controller ثاني إلزامي** (البرنامج يدعم إضافة Additional DC). DC واحد = Single Point of Failure.

## Architecture
```
 [Browser (React, AR/EN)] ──HTTPS+Kerberos/MFA──► [ServerGuard.Api  (ASP.NET Core, Windows Service)]
                                                      │  SignalR (live)    │ EF Core
 [ServerGuard.DR (WPF, offline)] ◄── encrypted ──┐    ▼                    ▼
                                                 │ [ServerGuard.Worker]  [SQL Server]
 [ServerGuard.Agent on each PC] ──gRPC+mTLS────► │  Quartz jobs: backup, scan, sync, health, detection
                                                 └─ [Backup Vault: Local/NAS + S3 ObjectLock + GDrive + Dropbox + OneDrive]
```
- **Stack**: .NET 10 (LTS)، ASP.NET Core، EF Core + SQL Server، Quartz.NET، Serilog، gRPC، React + TypeScript + Vite + MUI (RTL) + i18next + Recharts.
- **التنفيذ على Windows**: PowerShell مستضاف (`System.Management.Automation` runspace pool) لموديولات `ActiveDirectory`، `GroupPolicy`، `ADDSDeployment`، `SmbShare`، `FileServerResourceManager`، `Defender`، `NetSecurity`، `DnsServer`، `DhcpServer` + CIM/WMI للأداء. كل أمر يمر عبر طبقة `IPowerShellExecutor` واحدة (logging، timeout، input sanitization ضد injection — parameters فقط، لا string concatenation).
- **الأمان الداخلي**: تسجيل دخول بـ Windows Auth (Negotiate) + **TOTP MFA** + RBAC مربوط بمجموعات AD (SuperAdmin / AD-Operator / Helpdesk / Auditor) + **Audit Log غير قابل للتعديل** (hash-chained) لكل عملية + Service Account من نوع **gMSA** بأقل صلاحيات.

## هيكل المشروع
```
E:\WinServer(DN&AD)\
  src\ServerGuard.Core\           # Domain models, interfaces, crypto, IPowerShellExecutor
  src\ServerGuard.Infrastructure\ # EF Core, PowerShell/CIM adapters, cloud providers
  src\ServerGuard.Modules.*\      # Domain, Directory, Gpo, FileShare, Monitoring, Security, Backup, Cloud
  src\ServerGuard.Api\            # REST + SignalR, Windows Service host
  src\ServerGuard.Worker\         # Quartz scheduler jobs
  src\ServerGuard.Agent\          # Endpoint agent (Windows Service, MSI)
  src\ServerGuard.DR\             # WPF Disaster Recovery console (offline)
  web\                            # React dashboard
  tests\  (xUnit unit/integration + Pester for PS scripts)
  deploy\ (installer WiX, lab scripts for Hyper-V, docs)
```

## المراحل (Modules)

**Phase 0 — Foundation**: Solution، CI build، `IPowerShellExecutor`، RBAC + MFA + Audit، i18n/RTL shell للواجهة، Installer.

**Phase 1 — Domain & AD (طلب 1، 3)**
- Wizard: تثبيت AD DS + DNS → `Install-ADDSForest` (أو Additional DC / Join existing). فحص المتطلبات قبلها (IP ثابت، DNS، اسم السيرفر).
- إدارة OU (الأقسام) هرميًا، Users (إنشاء/تعطيل/Reset/Unlock/Bulk import من CSV-Excel)، Groups، Computers (Pre-stage، Move، Disable)، Fine-Grained Password Policies.
- **صلاحيات**: Delegation على OU، عضوية المجموعات، Logon Hours، Workstation restrictions، تعطيل فوري للحساب.
- **تحكم بالجهاز**: عبر الـ Agent — Restart/Shutdown/Lock، USB block، تثبيت/إزالة برامج، قائمة البرامج والعمليات، Remote session (رابط RDP/Quick Assist).

**Phase 2 — Group Policy & File Server (طلب 1)**
- GPO: إنشاء/ربط/نسخ/Backup/Restore + **مكتبة قوالب جاهزة** (Password policy، Screen lock، USB block، Drive mapping، Wallpaper، Disable CMD/Control Panel، Windows Update، Firewall baseline، Microsoft Security Baseline).
- File Server: إنشاء Shares + NTFS ACL عبر واجهة (Access-Based Enumeration)، **FSRM** (Quotas + File Screening لمنع امتدادات Ransomware)، DFS Namespace اختياري، Shadow Copies، تقرير "مين له صلاحية على إيه".

**Phase 3 — Agent & Dashboard (طلب 2، 4)**
- Agent: CPU/RAM/Disk/Network، SMART للهارد، Uptime، Event Logs مهمة، حالة Defender، آخر Windows Update، Inventory للبرامج والهاردوير. اتصال gRPC + mTLS بشهادة لكل جهاز.
- Dashboard (live بـ SignalR): المستخدمين النشطين/المقفولين/المنتهية كلمات مرورهم، آخر Logon، الأجهزة Online/Offline، تنبيهات، صحة الـ DC (`dcdiag`/replication)، Timeline للأحداث، تقارير PDF/Excel.
- تنبيهات: Email + Telegram/Teams webhook.

**Phase 4 — Security Layers (طلب 4، 6)**
1. **Defender Management**: Quick/Full scan عن بُعد، تحديث Signatures، سياسات (Real-time، Cloud protection، **ASR rules**، **Controlled Folder Access**، Tamper protection)، Quarantine view.
2. **Host Firewall Manager**: Windows Firewall profiles/rules مركزيًا، Whitelist للبورتات بين الأجهزة والسيرفر، **Geo/IP auto-block**.
3. **Threat Detection Engine** (Worker): تحليل Security Events (4625/4740/4768/4769/4672/7045…) → كشف Brute-force، Password spray، Kerberoasting، Logon خارج المواعيد، إضافة لمجموعة Admins → إجراء تلقائي (Block IP، Disable account، Alert).
4. **Ransomware Defense**: Canary/Honeypot files في الـ Shares + FSRM screens → عند اللمس: فصل الـ Share وتعطيل المستخدم فورًا.
5. **File Integrity Monitoring** لمجلدات النظام والإعدادات الحساسة.
6. Integration اختياري مع Sophos عبر Syslog (إرسال الأحداث له).

**Phase 5 — Backup Engine + Encryption + Scheduling (طلب 7، 9)**
- ما يتنسخ: System State / AD (`wbadmin`)، GPO backups، DNS/DHCP export، Share data (VSS snapshot → incremental)، **إعدادات البرنامج + DB**.
- Format خاص `.sgbak`: chunked + dedup + compression (zstd) + **AES-256-GCM** لكل chunk + HMAC للـ manifest → أي تعديل/إصابة يُكتشف فورًا. المفتاح الرئيسي مغلف بـ DPAPI-NG/TPM + Recovery Key offline.
- **Scheduler** (Quartz): جداول يومية/أسبوعية/شهرية، Retention (GFS)، نوافذ زمنية، Bandwidth throttling، **Verification بعد كل نسخة** (فك وتحقق hash) + **Restore test شهري تلقائي** في Sandbox.
- قاعدة **3-2-1-1-0**: 3 نسخ، وسيطين، 1 خارجي، 1 immutable، 0 أخطاء تحقق.
- "دون إتلافها": Write-once، Atomic upload (temp ثم commit)، Versioning، ممنوع overwrite.

**Phase 6 — Cloud Providers (طلب 5)**
- Interface `IBackupTarget` + implementations: Google Drive (API v3، OAuth)، Dropbox، OneDrive/SharePoint (Graph)، **S3-compatible + Object Lock**، SFTP/NAS/SMB. إعداد من لوحة التحكم، Resumable uploads، Credentials مشفرة.

**Phase 7 — Disaster Recovery (طلب 8)**
- **Self-backup** للبرنامج نفسه (config + DB + keys wrapped) لكل الوجهات.
- **ServerGuard.DR** (WPF portable على USB): يعمل بدون شبكة/AD → يقرأ `.sgbak` بالـ Recovery Key → استعادة: AD Authoritative/Non-authoritative، GPOs، Shares + ACLs، إعدادات البرنامج على سيرفر جديد.
- **Runbook** تلقائي: "سيرفر جديد → ثبّت → استعد" بخطوات مرقمة، و **Standby mode**: نسخة البرنامج على الـ DC الثاني جاهزة للتفعيل (Failover).

## اقتراحات إضافية (مُوصى بها)
1. **Domain Controller ثاني** + DR site — أهم اقتراح لحجم +200.
2. **Windows LAPS**: كلمة مرور Admin محلي فريدة ومتغيرة لكل جهاز.
3. **Tiered Admin Model** + Protected Users group + منع Admins من الدخول على أجهزة المستخدمين.
4. **Patch Management** (WSUS integration) وتقرير الأجهزة غير المحدثة.
5. **Software Deployment** عن بُعد (MSI/winget) عبر الـ Agent.
6. **Self-service Password Reset** للمستخدمين.
7. **AD Security Assessment** دوري (مثل PingCastle-style checks): حسابات قديمة، كلمات مرور لا تنتهي، صلاحيات خطيرة.
8. **Sysmon + تصدير لـ SIEM** (Wazuh مجاني) لرؤية أعمق.
9. **Onboarding/Offboarding workflows**: موظف جديد = حساب + مجموعات + Share + بريد بضغطة واحدة؛ والعكس عند الاستقالة.
10. **Certificate Services (AD CS)** لاحقًا لـ mTLS و 802.1X.

## Verification
- **Lab**: Hyper-V على الجهاز الحالي (Windows 10 Pro) — VMs: WS2022 Eval (DC1)، WS2025 Eval (DC2/File)، Windows 11 Eval (Client + Agent). سكربت `deploy\lab\New-Lab.ps1` لبنائه.
- Unit tests (xUnit) لكل Module + **Pester** لسكربتات PowerShell + Integration tests ضد الـ Lab.
- سيناريوهات E2E: إنشاء Forest → OU/Users/GPO → Share + ACL → الـ Agent يظهر في الداشبورد → محاكاة Brute-force (يُحظر) → لمس Canary file (يُعزل المستخدم) → Backup مجدول لـ Local + S3 → تعديل byte في النسخة (يُكتشف) → **حذف DC1 واستعادته بالكامل بأداة DR** وقياس RTO.
- Security review + اختبار Injection على `IPowerShellExecutor`.

## ترتيب التنفيذ المقترح
Phase 0 → 1 → 5 (النسخ مبكرًا لحماية ما بنيناه) → 2 → 3 → 4 → 6 → 7. كل Phase تُسلَّم قابلة للتشغيل والاختبار في الـ Lab.
