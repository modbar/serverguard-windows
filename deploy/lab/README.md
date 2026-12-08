# معمل الاختبار (Hyper-V Lab)

بيبني بيئة تجربة معزولة على جهازك عشان نجرّب ServerGuard على دومين حقيقي قبل ما يوصل للشركة.

| الجهاز | الدور | IP |
|---|---|---|
| SG-DC1 | أول Domain Controller لـ `lab.local` + ServerGuard (السيرفر الأساسي) | 10.50.0.10 |
| SG-DC2 | Domain Controller تاني + ServerGuard (السيرفر الاحتياطي) | 10.50.0.11 |
| SG-CL1 | Windows 11 منضم للدومين + الـ Agent | 10.50.0.20 |

- الشبكة داخلية (`SGLab`) وبتطلع للنت بـ NAT. **مش بتلمس كارت الشبكة الحقيقي ولا دومين الشركة.**
- محتاج: Hyper-V شغال، حوالي 12 GB رام فاضية، و 60 GB مساحة على E:.
- باسورد الأدمن بيتعمل عشوائي مرة واحدة ويتحفظ في `E:\SGLab\lab-secrets.json` (برا المشروع).

## الملفات المطلوبة (نسخ تجريبية مجانية من Microsoft — 180 يوم للسيرفر، 90 للويندوز)
- Windows Server 2022 أو 2025 Evaluation (ISO) من Microsoft Evaluation Center.
- Windows 11 Enterprise Evaluation (ISO) — اختياري، من غيره مفيش اختبار الـ Agent.

## التشغيل (PowerShell كـ Administrator)
```powershell
cd "E:\WinServer(DN&AD)\deploy\lab"
.\New-Lab.ps1 -ServerIso D:\ISO\server2022.iso -ClientIso D:\ISO\win11.iso
.\Test-Lab.ps1
```
- `New-Lab.ps1` بياخد حوالي ساعة أول مرة (تجهيز الـ images + ترقية الـ DCs). لو وقف في النص شغّله تاني — بيكمل من مكانه.
- لو عايز تقف عند مرحلة: `-Until Vms` أو `-Until Domain` أو `-Until ServerGuard`.
- بيستخدم أحدث `artifacts\ServerGuard-Setup-*.exe`، أو حدد واحد بـ `-Installer`.

## اختبارات Test-Lab.ps1
بيكلم الـ API الحقيقي (Windows auth + MFA) ويطبع PASS/FAIL ويحفظ النتيجة في `E:\SGLab\e2e-*.csv`:
- الدخول والأدوار، حالة الدومين.
- OU ومستخدم تجريبي (`SG-E2E` / `sg.e2e`): إنشاء، باسورد، تعطيل/تفعيل، حذف — وبيتمسحوا في الآخر.
- GPO، الـ Shares، الأمان، فحص أمان AD، الصلاحيات المميزة، الموافقات، النسخ الاحتياطي، تقرير Excel، سلسلة سجل العمليات، صحة الـ DCs.
- السيرفر الاحتياطي: DC1 أساسي ← DC2 احتياطي، ويتأكد إن النسخة وصلت.
- الـ Agent: بيتثبت على SG-CL1 ويتأكد إنه ظهر Online.

أول مرة بيسجّل MFA لـ `LAB\Administrator` على كل سيرفر، والـ secret بيتحفظ في `E:\SGLab\mfa-SG-DC1.txt` — تقدر تضيفه في تطبيق Authenticator عشان تدخل اللوحة من المتصفح: `https://10.50.0.10:8443`.

تخطّي جزء: `.\Test-Lab.ps1 -Skip agent,standby`

## المسح
```powershell
.\Remove-Lab.ps1                      # الأجهزة والشبكة (بيسأل قبل كل حاجة)
.\Remove-Lab.ps1 -IncludeBaseImages   # ومعاهم الـ images الأساسية
```
