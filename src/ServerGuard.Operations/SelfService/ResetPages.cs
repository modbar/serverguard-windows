namespace ServerGuard.Operations.SelfService;

/// <summary>
/// Employee pages: https://SERVER/reset (forgot password — no sign-in) and https://SERVER/reset/enroll (register the
/// phone, from a domain PC). Self-contained; scripts are separate files because the Content-Security-Policy forbids inline scripts.
/// </summary>
public static class ResetPages
{
    private const string Head = """
        <!doctype html>
        <html lang="ar" dir="rtl">
        <head>
        <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{{TITLE}}</title>
        <style>
          :root { color-scheme: light dark; --bg:#f4f6f8; --card:#fff; --fg:#1d2630; --muted:#5f6b7a; --pri:#1565c0; --ok:#2e7d32; --bad:#c62828; }
          @media (prefers-color-scheme: dark) { :root { --bg:#12161b; --card:#1c232b; --fg:#e7ecf1; --muted:#9aa7b4; } }
          body { margin:0; font-family: "Segoe UI", Tahoma, sans-serif; background:var(--bg); color:var(--fg); }
          main { max-width: 520px; margin: 32px auto; padding: 0 16px; }
          .card { background:var(--card); border-radius:12px; padding:20px; box-shadow:0 1px 4px rgba(0,0,0,.08); }
          h1 { font-size:22px; margin:0 0 6px; } p { color:var(--muted); margin:4px 0 14px; }
          label { display:block; font-weight:600; margin:12px 0 6px; }
          input { width:100%; box-sizing:border-box; padding:10px; border:1px solid #9aa7b4; border-radius:8px; font:inherit; background:transparent; color:inherit; direction:ltr; text-align:left; }
          button { margin-top:16px; background:var(--pri); color:#fff; border:0; border-radius:8px; padding:10px 22px; font:inherit; cursor:pointer; }
          button:disabled { opacity:.6; }
          .msg { margin-top:14px; font-weight:600; } .ok { color:var(--ok); } .bad { color:var(--bad); }
          .en { direction:ltr; text-align:left; color:var(--muted); font-size:13px; }
          .qr { text-align:center; margin:12px 0; } .qr img { background:#fff; padding:8px; border-radius:8px; }
          code { direction:ltr; display:inline-block; word-break:break-all; }
          ol { padding-inline-start:20px; color:var(--muted); }
        </style>
        </head>
        <body><main><div class="card">
        """;

    private const string Foot = """
        </div></main>
        <script src="/reset.js"></script>
        </body></html>
        """;

    public static readonly string Reset = Head.Replace("{{TITLE}}", "إعادة تعيين كلمة المرور | Reset password") + """
          <h1>نسيت كلمة المرور؟</h1>
          <p>اكتب اسم المستخدم، والكود المكون من 6 أرقام من تطبيق Authenticator على موبايلك، وكلمة مرور جديدة.</p>
          <p class="en">Forgot your password? Enter your user name, the 6-digit code from the Authenticator app on your phone, and a new password.</p>
          <form id="reset">
            <label for="user">اسم المستخدم / User name</label>
            <input id="user" autocomplete="username" required maxlength="100" placeholder="ahmed.ali">
            <label for="code">الكود / Code</label>
            <input id="code" inputmode="numeric" autocomplete="one-time-code" required pattern="[0-9]{6}" maxlength="6" placeholder="123456">
            <label for="pw1">كلمة المرور الجديدة / New password</label>
            <input id="pw1" type="password" autocomplete="new-password" required minlength="8" maxlength="128">
            <label for="pw2">تأكيد كلمة المرور / Confirm</label>
            <input id="pw2" type="password" autocomplete="new-password" required minlength="8" maxlength="128">
            <button id="go" type="submit">تغيير كلمة المرور / Change password</button>
            <div id="msg" class="msg"></div>
          </form>
          <p style="margin-top:18px">لم تسجل موبايلك بعد؟ من جهاز الشركة افتح <code>/reset/enroll</code> أو تواصل مع IT.</p>
        """ + Foot;

    public static readonly string Enroll = Head.Replace("{{TITLE}}", "تسجيل الموبايل | Register your phone") + """
          <h1>تسجيل الموبايل لاستعادة كلمة المرور</h1>
          <p>سجّل موبايلك مرة واحدة، وبعد كده لو نسيت كلمة المرور تقدر تغيرها بنفسك من صفحة /reset.</p>
          <p class="en">Register your phone once; if you forget your password later you can reset it yourself at /reset.</p>
          <div id="who" class="en"></div>
          <button id="start" type="button">ابدأ التسجيل / Start</button>
          <div id="step2" hidden>
            <ol>
              <li>ثبّت تطبيق Microsoft Authenticator أو Google Authenticator على الموبايل.</li>
              <li>اضغط + ثم "Scan a QR code" وصوّر الكود ده.</li>
              <li>اكتب الكود المكون من 6 أرقام اللي ظهر في التطبيق.</li>
            </ol>
            <div class="qr"><img id="qr" alt="QR" width="240" height="240"></div>
            <p class="en">Can't scan? Enter this key manually: <code id="secret"></code></p>
            <form id="confirm">
              <label for="code">الكود / Code</label>
              <input id="code" inputmode="numeric" autocomplete="one-time-code" required pattern="[0-9]{6}" maxlength="6" placeholder="123456">
              <button type="submit">تأكيد / Confirm</button>
            </form>
          </div>
          <div id="msg" class="msg"></div>
        """ + Foot;

    public const string Script = """
        (function () {
          const $ = id => document.getElementById(id);
          const msg = (text, ok) => { const m = $('msg'); m.textContent = text; m.className = 'msg ' + (ok ? 'ok' : 'bad'); };
          const post = async (url, body) => {
            const r = await fetch(url, { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
            let data = {}; try { data = await r.json(); } catch (e) { }
            if (!r.ok) throw new Error(data.error || ('Error ' + r.status));
            return data;
          };
          const reset = $('reset');
          if (reset) reset.addEventListener('submit', async e => {
            e.preventDefault();
            if ($('pw1').value !== $('pw2').value) { msg('كلمتا المرور غير متطابقتين / Passwords do not match', false); return; }
            $('go').disabled = true; msg('', true);
            try {
              const d = await post('/api/reset', { user: $('user').value, code: $('code').value, newPassword: $('pw1').value });
              reset.reset();
              msg('تم تغيير كلمة المرور للمستخدم ' + d.user + '. سجّل الدخول بها الآن. / Password changed: sign in with it now.', true);
            } catch (err) { msg(err.message, false); }
            finally { $('go').disabled = false; }
          });
          const start = $('start');
          if (start) {
            fetch('/api/reset/me', { credentials: 'include' }).then(r => r.ok ? r.json() : null).then(d => {
              if (d) $('who').textContent = 'Signed in as ' + d.user + (d.enrolled ? ' — a phone is already registered (registering again replaces it).' : '');
            });
            start.addEventListener('click', async () => {
              start.disabled = true; msg('', true);
              try {
                const d = await post('/api/reset/me/enroll');
                $('qr').src = d.qrPng; $('secret').textContent = d.secret; $('step2').hidden = false; start.hidden = true;
              } catch (err) { msg(err.message, false); start.disabled = false; }
            });
            $('confirm').addEventListener('submit', async e => {
              e.preventDefault();
              try {
                await post('/api/reset/me/confirm', { code: $('code').value });
                $('step2').hidden = true;
                msg('تم تسجيل الموبايل بنجاح. / Your phone is registered.', true);
              } catch (err) { msg(err.message, false); }
            });
          }
        })();
        """;
}
