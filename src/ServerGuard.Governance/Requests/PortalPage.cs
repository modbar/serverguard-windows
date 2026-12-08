namespace ServerGuard.Governance.Requests;

/// <summary>
/// The employee portal at https://SERVER/portal (any domain user, signed in with Windows): "Help me" tickets with a
/// screenshot, requests from the catalog, the user's own requests and tickets, and approvals waiting for a manager.
/// When the service desk module is loaded it also shows ready solutions (knowledge base), and suggests them while the
/// employee types the problem.
/// Self-contained page; the script is a separate file because the Content-Security-Policy forbids inline scripts.
/// </summary>
public static class PortalPage
{
    public const string Html = """
        <!doctype html>
        <html lang="ar" dir="rtl">
        <head>
        <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <title>خدمات IT | IT services</title>
        <style>
          :root { color-scheme: light dark; --bg:#f4f6f8; --card:#fff; --fg:#1d2630; --muted:#5f6b7a; --pri:#1565c0; --ok:#2e7d32; --bad:#c62828; --line:#dde3ea; }
          @media (prefers-color-scheme: dark) { :root { --bg:#12161b; --card:#1c232b; --fg:#e7ecf1; --muted:#9aa7b4; --line:#2c3640; } }
          body { margin:0; font-family:"Segoe UI", Tahoma, sans-serif; background:var(--bg); color:var(--fg); }
          header { background:var(--pri); color:#fff; padding:14px 20px; display:flex; gap:12px; align-items:center; }
          header h1 { font-size:20px; margin:0; flex:1; } header span { opacity:.85; font-size:14px; direction:ltr; }
          main { max-width:860px; margin:20px auto; padding:0 16px; }
          nav { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px; }
          nav button { background:var(--card); color:var(--fg); border:1px solid var(--line); }
          nav button.on { background:var(--pri); color:#fff; border-color:var(--pri); }
          .card { background:var(--card); border-radius:12px; padding:18px; box-shadow:0 1px 4px rgba(0,0,0,.08); margin-bottom:14px; }
          h2 { font-size:18px; margin:0 0 8px; } p, .muted { color:var(--muted); margin:4px 0 12px; }
          label { display:block; font-weight:600; margin:12px 0 6px; }
          input, textarea, select { width:100%; box-sizing:border-box; padding:9px; border:1px solid #9aa7b4; border-radius:8px; font:inherit; background:transparent; color:inherit; }
          select option { color:#000; } textarea { min-height:110px; }
          button { background:var(--pri); color:#fff; border:0; border-radius:8px; padding:9px 18px; font:inherit; cursor:pointer; }
          button.ghost { background:transparent; color:var(--pri); border:1px solid var(--pri); }
          button.bad { background:var(--bad); } button:disabled { opacity:.6; }
          .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-top:14px; }
          .msg { margin-top:12px; font-weight:600; } .ok { color:var(--ok); } .err { color:var(--bad); }
          .item { border:1px solid var(--line); border-radius:10px; padding:12px; margin:8px 0; }
          .item h3 { margin:0 0 4px; font-size:16px; } .chip { display:inline-block; padding:2px 10px; border-radius:12px; font-size:12px; background:var(--line); margin-inline-start:6px; }
          .chip.done, .chip.resolved, .chip.closed { background:#c8e6c9; color:#1b5e20; } .chip.rejected, .chip.failed { background:#ffcdd2; color:#b71c1c; }
          .chip.pending-manager, .chip.pending-it, .chip.open, .chip.in-progress, .chip.waiting { background:#fff3cd; color:#7a5800; }
          .shot { max-width:100%; border-radius:8px; margin-top:8px; border:1px solid var(--line); }
          .comment { border-inline-start:3px solid var(--line); padding:4px 10px; margin:6px 0; white-space:pre-wrap; }
          .hidden { display:none; } .ltr { direction:ltr; display:inline-block; }
          .suggest { border:1px dashed var(--pri); border-radius:10px; padding:10px 12px; margin-top:10px; }
          .suggest a, .art a { color:var(--pri); cursor:pointer; text-decoration:underline; } .kbbody { white-space:pre-wrap; line-height:1.6; }
        </style>
        </head>
        <body>
        <header><h1>خدمات IT — IT services</h1><span id="who"></span></header>
        <main>
          <nav>
            <button data-tab="help" class="on">🆘 ساعدني / Help me</button>
            <button data-tab="kb" class="hidden" id="kbTab">💡 حلول جاهزة / Solutions</button>
            <button data-tab="request">📝 طلب جديد / New request</button>
            <button data-tab="mine">📋 طلباتي / My requests</button>
            <button data-tab="approve" class="hidden" id="approveTab">✅ محتاج موافقتي / To approve</button>
            <button data-tab="review" class="hidden" id="reviewTab">🔍 مراجعة الصلاحيات / Access review</button>
          </nav>

          <section id="help" class="card">
            <h2>عندك مشكلة؟ / Need help?</h2>
            <p>اكتب المشكلة، وممكن ترفق صورة للشاشة. فريق IT هيشوف حالة جهازك ويرد عليك هنا.</p>
            <form id="ticket">
              <label for="subject">العنوان / Subject</label>
              <input id="subject" required maxlength="150" placeholder="مثلاً: الطابعة مش بتطبع">
              <div id="suggest" class="suggest hidden"></div>
              <label for="category">النوع / Category</label>
              <select id="category">
                <option value="hardware">جهاز / Hardware</option><option value="software">برنامج / Software</option>
                <option value="network">نت وشبكة / Network</option><option value="printer">طابعة / Printer</option>
                <option value="email">إيميل / Email</option><option value="account">حساب وباسورد / Account</option>
                <option value="other" selected>حاجة تانية / Other</option>
              </select>
              <label for="priority">الأهمية / Priority</label>
              <select id="priority">
                <option value="low">مش مستعجل / Low</option><option value="normal" selected>عادي / Normal</option>
                <option value="high">مهم / High</option><option value="urgent">شغلي واقف / Urgent</option>
              </select>
              <label for="description">التفاصيل / Details</label>
              <textarea id="description" required maxlength="4000" placeholder="حصل إيه؟ وإمتى؟ وظهرت رسالة خطأ؟"></textarea>
              <div class="row">
                <button type="button" class="ghost" id="shotBtn">📷 صورة للشاشة / Screenshot</button>
                <button type="button" class="ghost hidden" id="shotDel">✖ شيل الصورة / Remove</button>
              </div>
              <img id="shotPrev" class="shot hidden" alt="screenshot">
              <div class="row"><button id="send" type="submit">ابعت / Send</button></div>
              <div id="helpMsg" class="msg"></div>
            </form>
          </section>

          <section id="kb" class="card hidden">
            <h2>حلول جاهزة / Ready solutions</h2>
            <p>دوّر على مشكلتك، يمكن ليها حل تعمله بنفسك في دقيقة. / Search: your problem may have a quick fix.</p>
            <input id="kbQ" maxlength="150" placeholder="مثلاً: الطابعة، الباسورد، النت بطيء / e.g. printer, password, slow internet">
            <div id="kbList"></div>
            <div id="kbView" class="hidden"></div>
          </section>

          <section id="request" class="card hidden">
            <h2>اطلب حاجة / Ask for something</h2>
            <p>اختار من القايمة. الطلب بيروح لمديرك أو لـ IT للموافقة، وبعد الموافقة بيتنفذ لوحده.</p>
            <div id="catalog"></div>
            <div class="item">
              <h3>حاجة مش في القايمة / Something else</h3>
              <form id="other">
                <input id="otherTitle" required maxlength="150" placeholder="محتاج إيه؟ / What do you need?">
                <textarea id="otherDetails" maxlength="2000" placeholder="تفاصيل / Details" style="margin-top:8px;min-height:70px"></textarea>
                <div class="row"><button type="submit">اطلب / Request</button></div>
              </form>
            </div>
            <div id="reqMsg" class="msg"></div>
          </section>

          <section id="mine" class="card hidden"><h2>طلباتي ومشاكلي / My requests and tickets</h2><div id="mineList"></div></section>
          <section id="approve" class="card hidden"><h2>طلبات محتاجة موافقتك / Waiting for your approval</h2><div id="approveList"></div></section>
          <section id="review" class="card hidden"><h2>مراجعة الصلاحيات / Access review</h2>
            <p class="muted">الناس دول في مجموعات بتديهم صلاحيات. أكّد إن كل واحد لسه محتاجها، أو اطلب شيلها. اللي مش هترد عليه بياخد القرار الافتراضي في آخر ميعاد. / Confirm each person still needs this access, or ask to remove it.</p>
            <div id="reviewList"></div></section>
        </main>
        <script src="/portal.js"></script>
        </body></html>
        """;

    public const string Script = """
        (function () {
          const $ = id => document.getElementById(id);
          const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
          const show = (el, text, ok) => { el.textContent = text; el.className = 'msg ' + (ok ? 'ok' : 'err'); };
          const call = async (method, url, body) => {
            const r = await fetch(url, { method, credentials: 'include', headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
            let data = null; try { data = await r.json(); } catch (e) { }
            if (!r.ok) throw new Error((data && data.error) || ('Error ' + r.status));
            return data;
          };
          const when = d => d ? new Date(d).toLocaleString() : '';
          const statusText = { 'pending-manager': 'مستني المدير', 'pending-it': 'مستني IT', 'approved': 'اتوافق عليه', 'done': 'اتنفذ', 'rejected': 'اترفض', 'failed': 'فشل', 'cancelled': 'اتلغى',
            'open': 'مفتوحة', 'in-progress': 'شغالين عليها', 'waiting': 'مستنيين ردك', 'resolved': 'اتحلت', 'closed': 'اتقفلت' };
          const chip = s => '<span class="chip ' + esc(s) + '">' + esc(statusText[s] || s) + '</span>';

          let me = null;
          const tabs = document.querySelectorAll('nav button');
          const open = name => {
            tabs.forEach(b => b.classList.toggle('on', b.dataset.tab === name));
            ['help', 'kb', 'request', 'mine', 'approve', 'review'].forEach(s => $(s).classList.toggle('hidden', s !== name));
            if (name === 'kb') { $('kbView').classList.add('hidden'); loadKb($('kbQ').value); }
            if (name === 'mine') loadMine(); if (name === 'approve') loadApprove(); if (name === 'request') loadCatalog(); if (name === 'review') loadReview();
          };
          tabs.forEach(b => b.addEventListener('click', () => open(b.dataset.tab)));

          call('GET', '/api/portal/me').then(d => {
            me = d; $('who').textContent = d.user + (d.computer ? ' · ' + d.computer : '');
            if (d.isManager) $('approveTab').classList.remove('hidden');
            if (d.reviews > 0) { $('reviewTab').classList.remove('hidden'); $('reviewTab').textContent += ' (' + d.reviews + ')'; if (location.hash === '#review') open('review'); }
          }).catch(e => show($('helpMsg'), e.message, false));
          if (location.hash === '#request') open('request'); if (location.hash === '#mine') open('mine');

          // ---- knowledge base (only when the service desk module answers) ----
          const debounce = (f, ms) => { let h; return (...a) => { clearTimeout(h); h = setTimeout(() => f(...a), ms); }; };
          const artItem = a => '<div class="item art"><h3><a data-art="' + a.id + '">' + esc(a.title) + '</a></h3><div class="muted">' + esc(a.snippet) + '</div></div>';
          const bindArticles = root => root.querySelectorAll('[data-art]').forEach(x => x.addEventListener('click', () => showArticle(x.dataset.art)));
          call('GET', '/api/portal/kb').then(list => {
            $('kbTab').classList.remove('hidden');
            if (location.hash === '#kb') open('kb');
          }).catch(() => { });
          async function loadKb(q) {
            try {
              const list = await call('GET', '/api/portal/kb?q=' + encodeURIComponent(q || ''));
              $('kbList').innerHTML = list.length ? list.map(artItem).join('') : '<p>ملقيناش حل جاهز. افتح مشكلة من "ساعدني". / Nothing found: open a ticket from "Help me".</p>';
              bindArticles($('kbList'));
            } catch (e) { $('kbList').innerHTML = '<p class="err">' + esc(e.message) + '</p>'; }
          }
          $('kbQ').addEventListener('input', debounce(() => { $('kbView').classList.add('hidden'); loadKb($('kbQ').value); }, 350));
          async function showArticle(id) {
            const a = await call('GET', '/api/portal/kb/' + id);
            open('kb');
            $('kbList').innerHTML = '';
            $('kbView').innerHTML = '<div class="item"><h3>' + esc(a.title) + '</h3><div class="kbbody">' + esc(a.body) + '</div>' +
              '<div class="row"><button data-fb="solved">✔ حلّت مشكلتي / Solved it</button><button class="ghost" data-fb="no">✖ مفادتش / Did not help</button>' +
              '<button class="ghost" data-fb="back">↩ رجوع / Back</button></div><div id="fbMsg" class="msg"></div></div>';
            $('kbView').classList.remove('hidden');
            $('kbView').querySelectorAll('[data-fb]').forEach(b => b.addEventListener('click', async () => {
              const k = b.dataset.fb;
              if (k === 'back') { $('kbView').classList.add('hidden'); loadKb($('kbQ').value); return; }
              await call('POST', '/api/portal/kb/' + id + '/feedback', { helpful: k === 'solved', solved: k === 'solved' }).catch(() => { });
              if (k === 'solved') { show($('fbMsg'), 'تمام! مبسوطين إنها اتحلت. / Great, glad it is fixed.', true); $('ticket').reset(); $('suggest').classList.add('hidden'); }
              else { if (!$('subject').value) $('subject').value = a.title; open('help'); show($('helpMsg'), 'آسفين. اكتب المشكلة وهنرد عليك. / Sorry: describe the problem and IT will answer.', true); }
            }));
          }
          $('subject').addEventListener('input', debounce(async () => {
            const q = $('subject').value.trim();
            if (q.length < 4) { $('suggest').classList.add('hidden'); return; }
            try {
              const list = (await call('GET', '/api/portal/kb?q=' + encodeURIComponent(q))).slice(0, 3);
              if (!list.length) { $('suggest').classList.add('hidden'); return; }
              $('suggest').innerHTML = '<b>💡 ممكن ده يحل مشكلتك / This may solve it:</b>' + list.map(a => '<div><a data-art="' + a.id + '">' + esc(a.title) + '</a></div>').join('');
              $('suggest').classList.remove('hidden');
              bindArticles($('suggest'));
            } catch (e) { $('suggest').classList.add('hidden'); }
          }, 450));

          // ---- screenshot (the browser asks which screen or window to share) ----
          let shot = null;
          $('shotBtn').addEventListener('click', async () => {
            try {
              const stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
              const video = document.createElement('video'); video.srcObject = stream; await video.play();
              await new Promise(r => setTimeout(r, 300));
              const scale = Math.min(1, 1600 / video.videoWidth);
              const c = document.createElement('canvas'); c.width = Math.round(video.videoWidth * scale); c.height = Math.round(video.videoHeight * scale);
              c.getContext('2d').drawImage(video, 0, 0, c.width, c.height);
              stream.getTracks().forEach(t => t.stop());
              shot = c.toDataURL('image/jpeg', 0.75);
              $('shotPrev').src = shot; $('shotPrev').classList.remove('hidden'); $('shotDel').classList.remove('hidden');
            } catch (e) { show($('helpMsg'), 'مقدرناش ناخد صورة للشاشة / Could not capture the screen: ' + e.message, false); }
          });
          $('shotDel').addEventListener('click', () => { shot = null; $('shotPrev').classList.add('hidden'); $('shotDel').classList.add('hidden'); });

          $('ticket').addEventListener('submit', async e => {
            e.preventDefault(); $('send').disabled = true;
            try {
              const t = await call('POST', '/api/portal/tickets', { subject: $('subject').value, description: $('description').value, category: $('category').value,
                priority: $('priority').value, screenshot: shot });
              $('ticket').reset(); shot = null; $('shotPrev').classList.add('hidden'); $('shotDel').classList.add('hidden');
              show($('helpMsg'), 'اتبعتت. رقم المشكلة #' + t.number + '. هترد عليك IT هنا في "طلباتي". / Sent: ticket #' + t.number, true);
            } catch (err) { show($('helpMsg'), err.message, false); }
            finally { $('send').disabled = false; }
          });

          // ---- catalog ----
          async function loadCatalog() {
            const items = await call('GET', '/api/portal/catalog');
            const comps = (me && me.computers) || [];
            $('catalog').innerHTML = items.length ? items.map(i => '<div class="item"><h3>' + esc(i.name) + (i.category ? '<span class="chip">' + esc(i.category) + '</span>' : '') + '</h3>' +
              (i.description ? '<div class="muted">' + esc(i.description) + '</div>' : '') +
              '<textarea data-details="' + i.id + '" maxlength="2000" placeholder="ليه محتاجه؟ / Why do you need it?" style="min-height:50px"></textarea>' +
              (i.kind === 'software' ? '<label>على أنهي جهاز؟ / On which PC?</label><input data-pc="' + i.id + '" class="ltr" style="direction:ltr" value="' + esc(comps[0] || (me && me.computer) || '') + '" maxlength="15">' : '') +
              '<div class="row"><button data-ask="' + i.id + '">اطلب / Request</button></div></div>').join('')
              : '<p>IT لسه مضافش حاجة للقايمة. استخدم "حاجة مش في القايمة". / Nothing in the catalog yet.</p>';
            document.querySelectorAll('[data-ask]').forEach(b => b.addEventListener('click', async () => {
              const id = b.dataset.ask; b.disabled = true;
              try {
                const pc = document.querySelector('[data-pc="' + id + '"]');
                const r = await call('POST', '/api/portal/requests', { itemId: id, details: document.querySelector('[data-details="' + id + '"]').value, computer: pc ? pc.value : null });
                show($('reqMsg'), 'اتبعت. طلب رقم #' + r.number + ' — ' + (statusText[r.status] || r.status), true);
              } catch (err) { show($('reqMsg'), err.message, false); }
              finally { b.disabled = false; }
            }));
          }
          $('other').addEventListener('submit', async e => {
            e.preventDefault();
            try {
              const r = await call('POST', '/api/portal/requests', { title: $('otherTitle').value, details: $('otherDetails').value });
              $('other').reset(); show($('reqMsg'), 'اتبعت. طلب رقم #' + r.number, true);
            } catch (err) { show($('reqMsg'), err.message, false); }
          });

          // ---- my requests and tickets ----
          async function loadMine() {
            const d = await call('GET', '/api/portal/mine');
            const req = d.requests.map(r => '<div class="item"><h3>#' + r.number + ' ' + esc(r.title) + chip(r.status) + '</h3><div class="muted">' + when(r.createdUtc) +
              (r.computer ? ' · <span class="ltr">' + esc(r.computer) + '</span>' : '') + '</div>' + (r.result ? '<div>' + esc(r.result) + '</div>' : '') +
              r.steps.filter(s => s.note && s.action !== 'created').map(s => '<div class="comment">' + esc(s.by) + ': ' + esc(s.note) + '</div>').join('') +
              (r.status === 'pending-manager' || r.status === 'pending-it' ? '<div class="row"><button class="ghost" data-cancel="' + r.id + '">الغي / Cancel</button></div>' : '') + '</div>').join('');
            const tk = d.tickets.map(t => '<div class="item"><h3>🆘 #' + t.number + ' ' + esc(t.subject) + chip(t.status) + '</h3><div class="muted">' + when(t.createdUtc) + '</div>' +
              '<div class="comment">' + esc(t.description) + '</div>' + t.comments.map(c => '<div class="comment"><b>' + esc(c.by) + '</b> · ' + when(c.at) + '<br>' + esc(c.text) + '</div>').join('') +
              (t.status !== 'closed' ? '<textarea data-reply="' + t.id + '" placeholder="رد / Reply" style="min-height:50px"></textarea><div class="row"><button data-send="' + t.id + '">ابعت / Send</button>' +
              '<button class="ghost" data-close="' + t.id + '">اتحلت، اقفلها / Solved, close</button></div>' : '') + '</div>').join('');
            $('mineList').innerHTML = (tk + req) || '<p>مفيش حاجة لسه. / Nothing yet.</p>';
            document.querySelectorAll('[data-cancel]').forEach(b => b.addEventListener('click', async () => { await call('POST', '/api/portal/requests/' + b.dataset.cancel + '/cancel'); loadMine(); }));
            document.querySelectorAll('[data-send]').forEach(b => b.addEventListener('click', async () => {
              const text = document.querySelector('[data-reply="' + b.dataset.send + '"]').value; if (!text.trim()) return;
              await call('POST', '/api/portal/tickets/' + b.dataset.send, { comment: text }); loadMine();
            }));
            document.querySelectorAll('[data-close]').forEach(b => b.addEventListener('click', async () => { await call('POST', '/api/portal/tickets/' + b.dataset.close, { status: 'closed' }); loadMine(); }));
          }

          // ---- access review ----
          async function loadReview() {
            const list = await call('GET', '/api/portal/reviews/');
            const label = { keep: '✔ هتفضل / Kept', remove: '✖ هتتشال / To remove', pending: '' };
            $('reviewList').innerHTML = list.length ? list.map(x => '<div class="item"><h3>' + esc(x.item.memberName) + ' <span class="ltr muted">(' + esc(x.item.memberSam) + ')</span>' +
              (x.item.decision !== 'pending' ? '<span class="chip">' + label[x.item.decision] + '</span>' : '') + '</h3>' +
              '<div class="muted">المجموعة / Group: <b>' + esc(x.item.groupName) + '</b>' + (x.item.privileged ? ' ⚠️ صلاحيات أدمن / admin access' : '') + ' · ' + esc(x.campaign) + ' · آخر ميعاد / due ' + when(x.dueUtc) + '</div>' +
              (x.item.note ? '<div class="comment">' + esc(x.item.note) + '</div>' : '') +
              '<div class="row"><button data-keep="' + x.campaignId + '/' + x.item.id + '">لسه محتاجها / Keep</button>' +
              '<button class="bad" data-drop="' + x.campaignId + '/' + x.item.id + '">شيلها / Remove</button></div></div>').join('')
              : '<p>مفيش حاجة مطلوبة منك. / Nothing to review.</p>';
            const decide = async (key, decision) => {
              let note = null;
              if (decision === 'remove') { note = prompt('ليه الصلاحية دي تتشال؟ / Why remove this access?'); if (!note) return; }
              await call('POST', '/api/portal/reviews/' + key, { decision, note }); loadReview();
            };
            document.querySelectorAll('[data-keep]').forEach(b => b.addEventListener('click', () => decide(b.dataset.keep, 'keep').catch(e => alert(e.message))));
            document.querySelectorAll('[data-drop]').forEach(b => b.addEventListener('click', () => decide(b.dataset.drop, 'remove').catch(e => alert(e.message))));
          }

          // ---- manager approvals ----
          async function loadApprove() {
            const list = await call('GET', '/api/portal/approvals');
            $('approveList').innerHTML = list.length ? list.map(r => '<div class="item"><h3>#' + r.number + ' ' + esc(r.title) + '</h3><div class="muted">' + esc(r.displayName || r.user) + ' · ' + when(r.createdUtc) +
              (r.computer ? ' · <span class="ltr">' + esc(r.computer) + '</span>' : '') + '</div>' + (r.details ? '<div class="comment">' + esc(r.details) + '</div>' : '') +
              '<input data-note="' + r.id + '" placeholder="ملاحظة (اختياري) / Note" style="margin-top:8px"><div class="row"><button data-yes="' + r.id + '">موافق / Approve</button>' +
              '<button class="bad" data-no="' + r.id + '">رفض / Reject</button></div></div>').join('') : '<p>مفيش طلبات مستنياك. / Nothing waiting.</p>';
            const decide = async (id, approve) => { await call('POST', '/api/portal/approvals/' + id, { approve, note: document.querySelector('[data-note="' + id + '"]').value }); loadApprove(); };
            document.querySelectorAll('[data-yes]').forEach(b => b.addEventListener('click', () => decide(b.dataset.yes, true).catch(e => alert(e.message))));
            document.querySelectorAll('[data-no]').forEach(b => b.addEventListener('click', () => decide(b.dataset.no, false).catch(e => alert(e.message))));
          }
        })();
        """;
}
