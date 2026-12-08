namespace ServerGuard.WebFilter;

/// <summary>
/// The small page employees open when a site is blocked (https://SERVER:8443/request). Self-contained (no dashboard,
/// no ServerGuard role needed); the script is a separate file because the site's Content-Security-Policy forbids inline scripts.
/// </summary>
public static class RequestPage
{
    public const string Html = """
        <!doctype html>
        <html lang="ar" dir="rtl">
        <head>
        <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <title>طلب فتح موقع | Website request</title>
        <style>
          :root { color-scheme: light dark; --bg:#f4f6f8; --card:#fff; --fg:#1d2630; --muted:#5f6b7a; --pri:#1565c0; --ok:#2e7d32; --bad:#c62828; --warn:#ed6c02; }
          @media (prefers-color-scheme: dark) { :root { --bg:#12161b; --card:#1c232b; --fg:#e7ecf1; --muted:#9aa7b4; } }
          body { margin:0; font-family: "Segoe UI", Tahoma, sans-serif; background:var(--bg); color:var(--fg); }
          main { max-width: 720px; margin: 32px auto; padding: 0 16px; }
          .card { background:var(--card); border-radius:12px; padding:20px; box-shadow:0 1px 4px rgba(0,0,0,.08); margin-bottom:16px; }
          h1 { font-size:22px; margin:0 0 6px; } p { color:var(--muted); margin:4px 0 14px; }
          label { display:block; font-weight:600; margin:12px 0 6px; }
          input, textarea { width:100%; box-sizing:border-box; padding:10px; border:1px solid #9aa7b4; border-radius:8px; font:inherit; background:transparent; color:inherit; }
          input[dir=ltr] { text-align:left; }
          button { margin-top:14px; background:var(--pri); color:#fff; border:0; border-radius:8px; padding:10px 22px; font:inherit; cursor:pointer; }
          button:disabled { opacity:.6; }
          .msg { margin-top:12px; } .ok { color:var(--ok); } .bad { color:var(--bad); }
          table { width:100%; border-collapse:collapse; } td, th { padding:8px 6px; border-bottom:1px solid rgba(127,127,127,.25); text-align:start; font-size:14px; }
          .chip { border-radius:12px; padding:2px 10px; font-size:12px; color:#fff; }
          .pending { background:var(--warn); } .approved { background:var(--ok); } .denied { background:var(--bad); }
          .en { direction:ltr; text-align:left; color:var(--muted); font-size:13px; }
        </style>
        </head>
        <body>
        <main>
          <div class="card">
            <h1>طلب فتح موقع</h1>
            <p>المواقع مقفولة ما عدا المسموح بها للعمل. اكتب الموقع الذي تحتاجه وسبب الحاجة إليه، وسيصل طلبك لمسؤول النظام.</p>
            <p class="en">Websites are blocked except those allowed for work. Enter the site you need and why; your request goes to the administrator.</p>
            <div id="who" class="en"></div>
            <form id="f">
              <label for="url">عنوان الموقع / Website address</label>
              <input id="url" dir="ltr" placeholder="www.example.com" required maxlength="500">
              <label for="reason">السبب / Reason</label>
              <textarea id="reason" rows="3" required maxlength="500"></textarea>
              <button id="send" type="submit">إرسال الطلب / Send</button>
              <div id="msg" class="msg"></div>
            </form>
          </div>
          <div class="card">
            <h1 style="font-size:18px">طلباتي / My requests</h1>
            <table><thead><tr><th>الموقع</th><th>الحالة</th><th>التاريخ</th><th>ملاحظة</th></tr></thead><tbody id="list"></tbody></table>
          </div>
        </main>
        <script src="/request.js"></script>
        </body>
        </html>
        """;

    public const string Script = """
        (function () {
          var labels = { pending: 'قيد المراجعة / Pending', approved: 'تمت الموافقة / Approved', denied: 'مرفوض / Denied' };
          function esc(s) { var d = document.createElement('div'); d.textContent = s == null ? '' : String(s); return d.innerHTML; }
          function load() {
            fetch('/api/webfilter/me', { credentials: 'include' }).then(function (r) { return r.json(); }).then(function (d) {
              document.getElementById('who').textContent = d.user;
              var rows = (d.requests || []).map(function (r) {
                var note = r.status === 'approved' ? (r.expiresUtc ? 'حتى / until ' + new Date(r.expiresUtc).toLocaleString() : '') : (r.note || '');
                return '<tr><td dir="ltr">' + esc(r.domain) + '</td><td><span class="chip ' + esc(r.status) + '">' + esc(labels[r.status] || r.status) +
                  '</span></td><td>' + esc(new Date(r.createdUtc).toLocaleString()) + '</td><td>' + esc(note) + '</td></tr>';
              });
              document.getElementById('list').innerHTML = rows.join('') || '<tr><td colspan="4">—</td></tr>';
            });
          }
          document.getElementById('f').addEventListener('submit', function (e) {
            e.preventDefault();
            var btn = document.getElementById('send'), msg = document.getElementById('msg');
            btn.disabled = true; msg.textContent = '';
            fetch('/api/webfilter/me/requests', {
              method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ url: document.getElementById('url').value, reason: document.getElementById('reason').value })
            }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); }).then(function (x) {
              msg.className = 'msg ' + (x.ok ? 'ok' : 'bad');
              msg.textContent = x.ok ? 'تم إرسال الطلب. سيُفتح الموقع خلال دقيقة من الموافقة. / Sent. The site opens about a minute after approval.' : (x.j.error || 'Error');
              if (x.ok) { document.getElementById('f').reset(); load(); }
            }).catch(function () { msg.className = 'msg bad'; msg.textContent = 'Error'; }).then(function () { btn.disabled = false; });
          });
          var q = new URLSearchParams(location.search).get('url');
          if (q) document.getElementById('url').value = q;
          load();
        })();
        """;
}
