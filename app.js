/* Before You Tap — user interface. MIT License. */
(function () {
  'use strict';

  const A = window.BeforeYouTap;
  const S = window.BeforeYouTapSamples;

  /* ---------------- Interface text (English + Vietnamese) ---------------- */
  const UI = {
    en: {
      skip: 'Skip to content',
      tagline: 'See the red flags before you trust a message.',
      bigText: 'Larger text',
      tabCheck: 'Check', tabPractice: 'Practice', tabAbout: 'How it works',
      inputLabel: 'Paste a text, email or chat message you’re not sure about',
      placeholder: 'e.g. “Your account has been locked. Verify now: …”',
      btnCheck: 'Check message', btnPaste: 'Paste', btnClear: 'Clear',
      privacyNote: 'Checked on your device. Nothing is uploaded.',
      pasteHint: 'Long-press the box and choose Paste.',
      examplesLabel: 'No message handy? Try an example:',
      emptyInput: 'Paste a message first.',
      verdict: { high: 'High risk — this looks like a scam', medium: 'Suspicious — be careful', low: 'Few warning signs found', none: 'No common warning signs found' },
      summaryFlags: (n) => `We found ${n} red flag${n === 1 ? '' : 's'}.`,
      summaryLow: 'That’s not a guarantee it’s safe. When in doubt, check with the company directly.',
      riskScore: 'Risk score',
      lang: { en: 'English message', vi: 'Vietnamese message', viNd: 'Vietnamese message · typed without accents' },
      linksCount: (n) => `${n} link${n === 1 ? '' : 's'} inspected`,
      onDevice: 'Checked on this device',
      sectionMessage: 'Your message, with red flags highlighted',
      sectionFlags: 'Red flags — and why they matter',
      sectionGood: 'Good signs',
      sectionLinks: 'Links in this message',
      sectionAdvice: 'What to do now',
      tapHint: 'Tap a highlight to see why.',
      found: 'Found:',
      hiddenChar: 'invisible character',
      linkGoesTo: 'Really goes to',
      linkMentions: (b, r) => `Uses the name ${b}, but it isn’t ${b}’s website. ${b}’s real site is ${r}.`,
      linkLooksLike: (b, r) => `Spelled to look like ${b}. ${b}’s real site is ${r}.`,
      linkShownAs: (u) => `On screen it looks like “${u}”.`,
      linkUserinfo: (s) => `The part “${s}@” is a decoy — browsers ignore it.`,
      linkOfficial: (b) => `This is a known official ${b} website.`,
      linkGov: 'This is an official government domain.',
      linkClean: 'No obvious problems with this link — but a clean link doesn’t make the whole message safe.',
      linkSafeNote: 'Links are shown in a safe, non-clickable form.',
      btnCopy: 'Copy a warning for family', btnShare: 'Share', btnAnother: 'Check another message',
      copied: 'Copied — paste it into a chat with your family.',
      copyFail: 'Couldn’t copy automatically. Select the text and copy it.',
      shareTitle: 'Before You Tap',
      shareHead: (v, s) => `⚠️ Before You Tap checked a message: ${v} (risk ${s}/100).`,
      shareFlags: 'Red flags:',
      shareDo: 'What to do:',
      shareFoot: 'Please don’t tap the link or send money or codes.',
      cats: {
        credentials: 'Codes & passwords', money: 'Money', urgency: 'Pressure', impersonation: 'Pretending',
        'too-good': 'Too good to be true', link: 'Link', channel: 'Moves you elsewhere', secrecy: 'Secrecy',
        tech: 'Hidden trick', pattern: 'Scam pattern', good: 'Good sign'
      },
      practiceTitle: 'Can you spot the scam?',
      practiceIntro: '10 messages written in the style of real scams — plus a few real ones. Decide, then see what Before You Tap finds.',
      practiceStart: 'Start practice',
      practiceProgress: (i, n, s) => `Message ${i} of ${n} · Score ${s}`,
      from: 'From',
      btnScam: '🚩 Scam', btnLegit: '✓ Looks real',
      fbRight: 'Correct!', fbWrong: 'Not quite.',
      fbScam: 'This one is a scam.', fbReal: 'This one is a real message.',
      fbFound: 'Before You Tap found:', fbNone: 'No red flags.',
      btnNext: 'Next message', btnFull: 'See full analysis', btnResults: 'See my score',
      translation: 'English translation',
      doneTitle: 'Practice complete',
      doneScore: (s, n) => `You got ${s} of ${n} right.`,
      doneGreat: 'Excellent eye! Share this with someone who gets a lot of suspicious messages.',
      doneGood: 'Nice work. Look back at the ones you missed — those are the tricks to remember.',
      doneTry: 'Scams are designed to fool everyone. That’s exactly why it helps to check before you tap.',
      btnAgain: 'Play again', btnCheckOwn: 'Check your own message',
      footer: 'Runs entirely in your browser — nothing you paste leaves your device. Made for GenHacks 2026 · Open source (MIT).'
    },
    vi: {
      skip: 'Bỏ qua tới nội dung',
      tagline: 'Thấy dấu hiệu lừa đảo trước khi tin một tin nhắn.',
      bigText: 'Chữ lớn hơn',
      tabCheck: 'Kiểm tra', tabPractice: 'Luyện tập', tabAbout: 'Cách hoạt động',
      inputLabel: 'Dán tin nhắn SMS, email hoặc tin chat mà bạn nghi ngờ',
      placeholder: 'VD: “Tài khoản của bạn bị khóa. Xác minh ngay tại: …”',
      btnCheck: 'Kiểm tra', btnPaste: 'Dán', btnClear: 'Xóa',
      privacyNote: 'Kiểm tra ngay trên máy bạn. Không tải gì lên mạng.',
      pasteHint: 'Nhấn giữ vào ô nhập và chọn Dán.',
      examplesLabel: 'Chưa có tin nhắn? Thử một ví dụ:',
      emptyInput: 'Hãy dán tin nhắn trước.',
      verdict: { high: 'Nguy cơ cao — rất giống lừa đảo', medium: 'Đáng ngờ — hãy cẩn thận', low: 'Có ít dấu hiệu cảnh báo', none: 'Không thấy dấu hiệu lừa đảo quen thuộc' },
      summaryFlags: (n) => `Tìm thấy ${n} dấu hiệu cảnh báo.`,
      summaryLow: 'Điều này không đảm bảo tin nhắn an toàn. Nếu nghi ngờ, hãy liên hệ trực tiếp với đơn vị.',
      riskScore: 'Điểm rủi ro',
      lang: { en: 'Tin nhắn tiếng Anh', vi: 'Tin nhắn tiếng Việt', viNd: 'Tin nhắn tiếng Việt · gõ không dấu' },
      linksCount: (n) => `Đã soi ${n} đường link`,
      onDevice: 'Kiểm tra trên máy này',
      sectionMessage: 'Tin nhắn của bạn, đã tô các dấu hiệu',
      sectionFlags: 'Dấu hiệu cảnh báo — và vì sao đáng lo',
      sectionGood: 'Dấu hiệu tốt',
      sectionLinks: 'Các đường link trong tin nhắn',
      sectionAdvice: 'Bạn nên làm gì',
      tapHint: 'Chạm vào chỗ được tô để xem lý do.',
      found: 'Phát hiện:',
      hiddenChar: 'ký tự ẩn',
      linkGoesTo: 'Thực sự dẫn tới',
      linkMentions: (b, r) => `Mượn tên ${b} nhưng không phải website của ${b}. Website thật của ${b} là ${r}.`,
      linkLooksLike: (b, r) => `Viết nhái giống ${b}. Website thật của ${b} là ${r}.`,
      linkShownAs: (u) => `Trên màn hình trông như “${u}”.`,
      linkUserinfo: (s) => `Phần “${s}@” chỉ để đánh lừa — trình duyệt bỏ qua nó.`,
      linkOfficial: (b) => `Đây là website chính thức đã biết của ${b}.`,
      linkGov: 'Đây là tên miền chính thức của cơ quan nhà nước.',
      linkClean: 'Link này không có vấn đề rõ ràng — nhưng link sạch không có nghĩa cả tin nhắn an toàn.',
      linkSafeNote: 'Link được hiển thị ở dạng an toàn, không bấm được.',
      btnCopy: 'Sao chép cảnh báo gửi người thân', btnShare: 'Chia sẻ', btnAnother: 'Kiểm tra tin khác',
      copied: 'Đã sao chép — dán vào tin nhắn gửi người thân nhé.',
      copyFail: 'Không tự sao chép được. Hãy bôi đen và sao chép.',
      shareTitle: 'Before You Tap',
      shareHead: (v, s) => `⚠️ Before You Tap đã kiểm tra một tin nhắn: ${v} (rủi ro ${s}/100).`,
      shareFlags: 'Dấu hiệu:',
      shareDo: 'Nên làm:',
      shareFoot: 'Đừng bấm link, đừng chuyển tiền hay đưa mã OTP nhé.',
      cats: {
        credentials: 'Mã & mật khẩu', money: 'Tiền', urgency: 'Gây áp lực', impersonation: 'Mạo danh',
        'too-good': 'Quá hời', link: 'Đường link', channel: 'Kéo sang kênh khác', secrecy: 'Bí mật',
        tech: 'Thủ thuật ẩn', pattern: 'Kiểu lừa đảo', good: 'Dấu hiệu tốt'
      },
      practiceTitle: 'Bạn có nhận ra tin lừa đảo?',
      practiceIntro: '10 tin nhắn mô phỏng chiêu lừa thật — xen lẫn vài tin thật. Hãy chọn, rồi xem Before You Tap phát hiện gì.',
      practiceStart: 'Bắt đầu',
      practiceProgress: (i, n, s) => `Tin ${i}/${n} · Điểm ${s}`,
      from: 'Từ',
      btnScam: '🚩 Lừa đảo', btnLegit: '✓ Tin thật',
      fbRight: 'Chính xác!', fbWrong: 'Chưa đúng.',
      fbScam: 'Đây là tin lừa đảo.', fbReal: 'Đây là tin nhắn thật.',
      fbFound: 'Before You Tap phát hiện:', fbNone: 'Không có dấu hiệu cảnh báo.',
      btnNext: 'Tin tiếp theo', btnFull: 'Xem phân tích đầy đủ', btnResults: 'Xem điểm',
      translation: 'Bản dịch tiếng Anh',
      doneTitle: 'Hoàn thành',
      doneScore: (s, n) => `Bạn trả lời đúng ${s}/${n}.`,
      doneGreat: 'Tinh mắt lắm! Hãy chia sẻ cho người hay nhận tin nhắn đáng ngờ.',
      doneGood: 'Làm tốt lắm. Xem lại các câu sai — đó là chiêu cần nhớ.',
      doneTry: 'Tin lừa được viết để đánh lừa tất cả mọi người. Vì thế nên kiểm tra trước khi bấm.',
      btnAgain: 'Chơi lại', btnCheckOwn: 'Kiểm tra tin của bạn',
      footer: 'Chạy hoàn toàn trong trình duyệt — tin nhắn bạn dán không rời khỏi máy. Làm cho GenHacks 2026 · Mã nguồn mở (MIT).'
    }
  };

  /* ---------------- State ---------------- */
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } }
  };
  const params = new URLSearchParams(location.search);
  let lang = params.get('lang') || store.get('byt-lang') || ((navigator.language || '').toLowerCase().startsWith('vi') ? 'vi' : 'en');
  if (!UI[lang]) lang = 'en';
  let lastResult = null;
  let lastText = '';
  const t = (k) => UI[lang][k];

  /* ---------------- Helpers ---------------- */
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === 'class') n.className = v;
        else if (k === 'text') n.textContent = v;
        else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
        else n.setAttribute(k, v === true ? '' : v);
      }
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return n;
  }
  function toast(msg) {
    const box = $('#toast');
    box.textContent = msg;
    box.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { box.hidden = true; }, 2600);
  }
  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      const ta = el('textarea', { style: 'position:fixed;left:-9999px;top:0', 'aria-hidden': 'true' });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch (err) { ok = false; }
      ta.remove();
      return ok;
    }
  }

  /* ---------------- Language & text size ---------------- */
  function applyLanguage() {
    document.documentElement.lang = lang;
    $$('[data-i18n]').forEach((n) => { const v = t(n.dataset.i18n); if (typeof v === 'string') n.textContent = v; });
    $$('[data-i18n-placeholder]').forEach((n) => { n.placeholder = t(n.dataset.i18nPlaceholder); });
    $$('[data-i18n-title]').forEach((n) => { n.title = t(n.dataset.i18nTitle); });
    $$('[data-lang-btn]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.langBtn === lang)));
    $$('[data-lang]').forEach((n) => { n.hidden = n.dataset.lang !== lang; });
    renderExamples();
    if (lastResult) renderResult(lastText, lastResult, false);
    renderPractice();
  }
  $$('[data-lang-btn]').forEach((b) => b.addEventListener('click', () => {
    lang = b.dataset.langBtn;
    store.set('byt-lang', lang);
    applyLanguage();
  }));
  const bigBtn = $('#bigText');
  function setBig(on) {
    document.documentElement.classList.toggle('big', on);
    bigBtn.setAttribute('aria-pressed', String(on));
    store.set('byt-big', on ? '1' : '0');
  }
  bigBtn.addEventListener('click', () => setBig(!document.documentElement.classList.contains('big')));
  if (store.get('byt-big') === '1') setBig(true);

  /* ---------------- Tabs ---------------- */
  const tabs = $$('[role="tab"]');
  function selectTab(id, focus) {
    tabs.forEach((tab) => {
      const on = tab.id === id;
      tab.setAttribute('aria-selected', String(on));
      tab.tabIndex = on ? 0 : -1;
      $('#' + tab.getAttribute('aria-controls')).hidden = !on;
      if (on && focus) tab.focus();
    });
  }
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => selectTab(tab.id));
    tab.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
      const next = tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
      selectTab(next.id, true);
    });
  });

  /* ---------------- Check a message ---------------- */
  const input = $('#msg');
  const results = $('#results');

  function verdictIcon(level) { return level === 'high' ? '!' : level === 'medium' ? '?' : 'i'; }

  function renderHighlighted(text, highlights) {
    const box = el('div', { class: 'message-box' });
    const appendPlain = (s) => {
      // Show invisible characters so people can see the trick.
      const parts = s.split(/([\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF])/);
      for (const p of parts) {
        if (!p) continue;
        if (/^[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]$/.test(p)) box.append(el('span', { class: 'hidden-char', title: t('hiddenChar'), 'aria-label': t('hiddenChar') }, '•'));
        else box.append(document.createTextNode(p));
      }
    };
    let pos = 0;
    for (const h of highlights) {
      if (h.start > pos) appendPlain(text.slice(pos, h.start));
      const titles = h.ids.map((id) => A.TEXT[id][lang][0]).join(' · ');
      const mark = el('mark', { class: `hl hl-${h.cat}`, title: titles, 'data-flag': h.id, tabindex: '0' }, text.slice(h.start, h.end));
      const jump = () => {
        const card = $(`.flag[data-flag="${h.id}"]`, results);
        if (!card) return;
        card.scrollIntoView({ behavior: 'smooth', block: 'center' });
        card.classList.remove('flash');
        void card.offsetWidth;
        card.classList.add('flash');
      };
      mark.addEventListener('click', jump);
      mark.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); jump(); } });
      box.append(mark);
      pos = h.end;
    }
    if (pos < text.length) appendPlain(text.slice(pos));
    return box;
  }

  function flagCard(f) {
    const ev = f.evidence.filter((e) => e.text).map((e) => e.text);
    const uniq = Array.from(new Set(ev)).slice(0, 3);
    return el('article', { class: `flag c-${f.cat}`, 'data-flag': f.id },
      el('div', { class: 'flag-top' },
        el('span', { class: `cat c-${f.cat}` }, t('cats')[f.cat] || f.cat),
        el('h4', null, f.title[lang])),
      el('p', null, f.explain[lang]),
      uniq.length ? el('div', { class: 'evidence' }, t('found') + ' ', ...uniq.map((s, i) => [el('q', null, s.length > 90 ? s.slice(0, 87) + '…' : s), i < uniq.length - 1 ? ' ' : ''])) : null
    );
  }

  function linkCard(u) {
    const safe = !u.risky && ((u.brand && u.brand.official) || u.gov);
    const notes = [];
    const f = (id) => u.flags.find((x) => x.id === id);
    if (f('link-brand-mismatch')) notes.push(t('linkMentions')(u.brand.name, u.brand.realDomain));
    if (f('link-lookalike')) notes.push(t('linkLooksLike')(u.brand.name, u.brand.realDomain));
    if (f('link-punycode')) notes.push(t('linkShownAs')(u.unicodeHost));
    if (f('link-userinfo')) notes.push(t('linkUserinfo')(f('link-userinfo').shown));
    if (u.brand && u.brand.official) notes.push(t('linkOfficial')(u.brand.name));
    else if (u.gov) notes.push(t('linkGov'));
    if (!u.risky && !notes.length) notes.push(t('linkClean'));
    const tags = u.flags.filter((x) => A.LINK_FLAGS[x.id].w > 0).map((x) => el('span', { class: 'pill' }, A.TEXT[x.id][lang][0]));
    return el('div', { class: 'link-item' + (safe ? ' safe' : '') },
      el('div', { class: 'defanged' }, u.defanged),
      el('div', { class: 'dest' }, t('linkGoesTo') + ': ', el('strong', null, u.registrable || u.host || u.raw)),
      ...notes.map((n) => el('div', { class: 'note' }, n)),
      tags.length ? el('div', { class: 'tags' }, tags) : null);
  }

  function renderResult(text, r, scroll) {
    results.textContent = '';
    results.hidden = false;
    const level = r.level;
    const warnings = r.flags.filter((f) => f.weight > 0);
    const good = r.flags.filter((f) => f.weight < 0);
    const langLabel = r.language.lang === 'vi' ? (r.language.noDiacritics ? t('lang').viNd : t('lang').vi) : t('lang').en;

    const verdict = el('div', { class: `verdict ${level}` },
      el('div', { class: 'verdict-head' },
        el('div', { class: 'verdict-icon', 'aria-hidden': 'true' }, verdictIcon(level)),
        el('div', null,
          el('h2', null, t('verdict')[level]),
          el('p', null, warnings.length ? t('summaryFlags')(warnings.length) + (level === 'low' ? ' ' + t('summaryLow') : '') : t('summaryLow')))),
      el('div', { class: 'meter', role: 'meter', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(r.score), 'aria-label': t('riskScore') },
        el('span', { style: `width:${Math.max(4, r.score)}%` })),
      el('div', { class: 'meta' },
        el('strong', null, `${t('riskScore')}: ${r.score}/100`),
        el('span', { class: 'pill' }, langLabel),
        r.urls.length ? el('span', { class: 'pill' }, t('linksCount')(r.urls.length)) : null,
        el('span', { class: 'pill ok' }, '🔒 ' + t('onDevice'))));
    results.append(verdict);

    // Message with highlights + legend
    const usedCats = Array.from(new Set(r.highlights.map((h) => h.cat)));
    results.append(el('section', { class: 'card' },
      el('h3', { class: 'section-title' }, t('sectionMessage')),
      renderHighlighted(text, r.highlights),
      usedCats.length ? el('div', { class: 'legend' },
        ...usedCats.map((c) => el('span', { class: 'swatch' }, el('i', { class: `hl-${c}` }), t('cats')[c])),
        el('span', { class: 'swatch' }, '· ' + t('tapHint'))) : null));

    if (warnings.length) {
      results.append(el('section', { class: 'card' },
        el('h3', { class: 'section-title' }, t('sectionFlags')),
        el('div', { class: 'flags' }, warnings.map(flagCard))));
    }

    if (r.urls.length) {
      results.append(el('section', { class: 'card' },
        el('h3', { class: 'section-title' }, t('sectionLinks')),
        el('div', { class: 'links' }, r.urls.map(linkCard)),
        el('p', { class: 'small', style: 'margin-top:8px' }, t('linkSafeNote'))));
    }

    if (good.length) {
      results.append(el('section', { class: 'card' },
        el('h3', { class: 'section-title' }, t('sectionGood')),
        el('div', { class: 'flags' }, good.map(flagCard))));
    }

    results.append(el('section', { class: 'card' },
      el('h3', { class: 'section-title' }, t('sectionAdvice')),
      el('ul', { class: 'advice' }, r.advice.map((a) => el('li', null, a[lang]))),
      el('div', { class: 'actions', style: 'margin-top:14px' },
        warnings.length ? el('button', { type: 'button', class: 'btn primary', onclick: () => copyWarning(r) }, t('btnCopy')) : null,
        navigator.share && warnings.length ? el('button', { type: 'button', class: 'btn', onclick: () => shareWarning(r) }, t('btnShare')) : null,
        el('button', { type: 'button', class: 'btn ghost', onclick: resetCheck }, t('btnAnother')))));

    if (scroll) results.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function warningText(r) {
    const top = r.flags.filter((f) => f.weight > 0 && f.cat !== 'pattern').slice(0, 4);
    return [
      t('shareHead')(t('verdict')[r.level], r.score),
      t('shareFlags'),
      ...top.map((f) => '• ' + f.title[lang]),
      t('shareDo') + ' ' + (r.advice[0] ? r.advice[0][lang] : ''),
      t('shareFoot')
    ].join('\n');
  }
  async function copyWarning(r) {
    toast((await copyText(warningText(r))) ? t('copied') : t('copyFail'));
  }
  async function shareWarning(r) {
    try { await navigator.share({ title: t('shareTitle'), text: warningText(r) }); } catch (e) { /* cancelled */ }
  }

  function runCheck(scroll) {
    const text = input.value;
    if (!text.trim()) { toast(t('emptyInput')); input.focus(); return; }
    lastText = text;
    lastResult = A.analyze(text);
    renderResult(text, lastResult, scroll !== false);
  }
  function resetCheck() {
    input.value = '';
    results.hidden = true;
    results.textContent = '';
    lastResult = null;
    window.scrollTo({ top: 0, behavior: 'smooth' });
    input.focus();
  }

  $('#checkBtn').addEventListener('click', () => runCheck(true));
  $('#clearBtn').addEventListener('click', resetCheck);
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) runCheck(true); });
  $('#pasteBtn').addEventListener('click', async () => {
    try {
      const clip = await navigator.clipboard.readText();
      if (clip) { input.value = clip; runCheck(true); }
    } catch (e) {
      $('#pasteHint').hidden = false;
      input.focus();
    }
  });

  function loadExample(id, scroll) {
    const s = S.byId(id);
    if (!s) return;
    input.value = s.text;
    selectTab('tab-check');
    runCheck(scroll);
  }
  function renderExamples() {
    const box = $('#exampleChips');
    box.textContent = '';
    for (const id of S.QUICK_EXAMPLES) {
      const s = S.byId(id);
      box.append(el('button', { type: 'button', class: 'chip', onclick: () => loadExample(id, true) }, s.label[lang]));
    }
  }

  /* ---------------- Practice game ---------------- */
  const practice = { started: false, i: 0, score: 0, answered: null, order: S.PRACTICE_ORDER.slice() };

  function renderPractice() {
    const root = $('#practice');
    root.textContent = '';
    const n = practice.order.length;
    if (!practice.started) {
      root.append(el('div', { class: 'card practice-card' },
        el('h2', { style: 'margin:0' }, t('practiceTitle')),
        el('p', { style: 'margin:0;color:var(--muted)' }, t('practiceIntro')),
        el('div', null, el('button', { type: 'button', class: 'btn primary big', onclick: () => { practice.started = true; renderPractice(); } }, t('practiceStart')))));
      return;
    }
    if (practice.i >= n) {
      const s = practice.score;
      root.append(el('div', { class: 'card practice-card', style: 'text-align:center' },
        el('h2', { style: 'margin:0' }, t('doneTitle')),
        el('p', { class: 'score-big' }, `${s}/${n}`),
        el('p', { style: 'margin:0' }, t('doneScore')(s, n)),
        el('p', { style: 'margin:0;color:var(--muted)' }, s === n ? t('doneGreat') : s >= 7 ? t('doneGood') : t('doneTry')),
        el('div', { class: 'actions', style: 'justify-content:center' },
          el('button', { type: 'button', class: 'btn primary', onclick: () => { Object.assign(practice, { i: 0, score: 0, answered: null }); renderPractice(); } }, t('btnAgain')),
          el('button', { type: 'button', class: 'btn', onclick: () => { selectTab('tab-check'); resetCheck(); } }, t('btnCheckOwn')))));
      return;
    }
    const sample = S.byId(practice.order[practice.i]);
    const answered = practice.answered;
    const card = el('div', { class: 'card practice-card' },
      el('div', { class: 'meta' }, el('strong', null, t('practiceProgress')(practice.i + 1, n, practice.score))),
      el('div', { class: 'progress', 'aria-hidden': 'true' }, el('span', { style: `width:${(practice.i / n) * 100}%` })),
      el('div', { class: 'phone' },
        el('div', { class: 'sender' }, `${t('from')}: ${sample.sender}`),
        el('div', { class: 'bubble', lang: sample.lang }, sample.text),
        sample.gloss ? el('details', { class: 'gloss', open: lang === 'en' ? true : null },
          el('summary', null, t('translation')), el('p', { style: 'margin:6px 0 0' }, sample.gloss)) : null),
      el('div', { class: 'answer-row' },
        el('button', { type: 'button', class: 'btn scam big' + (answered === true ? ' chosen' : ''), disabled: answered !== null, 'aria-pressed': answered === null ? null : String(answered === true), onclick: () => answer(true) }, t('btnScam')),
        el('button', { type: 'button', class: 'btn legit big' + (answered === false ? ' chosen' : ''), disabled: answered !== null, 'aria-pressed': answered === null ? null : String(answered === false), onclick: () => answer(false) }, t('btnLegit'))));

    if (answered !== null) {
      const right = answered === sample.scam;
      const r = A.analyze(sample.text);
      const top = r.flags.filter((f) => f.weight > 0 && f.cat !== 'pattern').slice(0, 4);
      card.append(el('div', { class: 'feedback ' + (right ? 'right' : 'wrong') },
        el('h3', null, (right ? t('fbRight') : t('fbWrong')) + ' ' + (sample.scam ? t('fbScam') : t('fbReal'))),
        el('p', null, sample.lesson[lang]),
        el('div', null, el('strong', null, t('fbFound') + ' '), top.length ? null : t('fbNone')),
        top.length ? el('div', { class: 'tags' }, top.map((f) => el('span', { class: `cat c-${f.cat}` }, f.title[lang]))) : null,
        el('div', { class: 'actions' },
          el('button', { type: 'button', class: 'btn primary', onclick: next }, practice.i + 1 >= n ? t('btnResults') : t('btnNext')),
          el('button', { type: 'button', class: 'btn', onclick: () => loadExample(sample.id, true) }, t('btnFull')))));
    }
    root.append(card);
  }
  function answer(saysScam) {
    const sample = S.byId(practice.order[practice.i]);
    practice.answered = saysScam;
    if (saysScam === sample.scam) practice.score++;
    renderPractice();
    const fb = $('#practice .feedback');
    if (fb) fb.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
  function next() {
    practice.i++;
    practice.answered = null;
    renderPractice();
    $('#practice').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  /* ---------------- Start ---------------- */
  applyLanguage();
  const openFromHash = () => {
    const hash = location.hash.replace('#', '');
    if (hash === 'practice') selectTab('tab-practice');
    else if (hash === 'about') selectTab('tab-about');
    else if (hash === 'check') selectTab('tab-check');
  };
  openFromHash();
  window.addEventListener('hashchange', openFromHash);
  if (params.get('example')) loadExample(params.get('example'), false);

  if ('serviceWorker' in navigator && location.protocol === 'https:' && !window.BYT_SINGLE_FILE) {
    navigator.serviceWorker.register('sw.js').catch(() => { /* offline support is optional */ });
  }
})();
