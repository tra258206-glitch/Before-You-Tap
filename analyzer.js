/*!
 * Before You Tap — on-device scam message analyzer
 * Runs entirely in the browser (or Node for tests). No network access.
 * Detects red flags in English and Vietnamese (with or without diacritics).
 * MIT License
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.BeforeYouTap = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const VERSION = '1.0.0';

  /* ------------------------------------------------------------------ */
  /* 1. Text normalization (keeps a map back to the original positions)  */
  /* ------------------------------------------------------------------ */

  // Invisible characters scammers use to slip past filters.
  const HIDDEN_RE = /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/;

  // Letters from other alphabets that look like Latin letters.
  const CONFUSABLES = {
    'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c',
    'т': 't', 'у': 'y', 'х': 'x', 'ѕ': 's', 'і': 'i', 'ї': 'i', 'ј': 'j', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q',
    'ԝ': 'w', 'ӏ': 'l', 'ү': 'y', 'ɡ': 'g', 'ı': 'i',
    'А': 'a', 'В': 'b', 'Е': 'e', 'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p', 'С': 'c', 'Т': 't',
    'Х': 'x', 'У': 'y', 'І': 'i', 'Ј': 'j', 'Ѕ': 's',
    'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'κ': 'k', 'ι': 'i', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ε': 'e',
    'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Ζ': 'z', 'Η': 'h', 'Ι': 'i', 'Κ': 'k', 'Μ': 'm', 'Ν': 'n', 'Ο': 'o',
    'Ρ': 'p', 'Τ': 't', 'Υ': 'y', 'Χ': 'x',
    '\u2018': "'", '\u2019': "'", '\u201B': "'", '\u2032': "'", '\u201C': '"', '\u201D': '"',
    '\u2013': '-', '\u2014': '-', '\u2212': '-', '\u00A0': ' ', '\u2009': ' ', '\u202F': ' '
  };

  /**
   * Lowercase, strip accents (so "mã OTP" and "ma OTP" match the same rule),
   * fold look-alike letters, drop invisible characters.
   * Returns the normalized string and, for every normalized character,
   * the index of the original character it came from.
   */
  function normalize(text) {
    let out = '';
    const map = [];
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (HIDDEN_RE.test(ch)) continue;
      let n = CONFUSABLES[ch] || ch;
      n = n.normalize('NFKD').replace(/[\u0300-\u036f]/g, '');
      n = n.replace(/[đĐ]/g, 'd').toLowerCase();
      for (let k = 0; k < n.length; k++) {
        out += n[k];
        map.push(i);
      }
    }
    return { text: out, map };
  }

  /* ------------------------------------------------------------------ */
  /* 2. Red-flag rules for message text                                  */
  /* ------------------------------------------------------------------ */

  // Each rule runs on normalized text. "negatable" rules are skipped when the
  // phrase is negated ("Never share this code" is what real services say).
  const RULES = [
    {
      id: 'ask-code', cat: 'credentials', w: 35, negatable: true,
      re: [
        /\b(?:send|give|share|provide|tell|text|reply with|forward|read out|read me|confirm)\b[^.!?\n]{0,40}?\b(?:otp|one[- ]time (?:pass(?:word|code)?|code)|verification code|security code|auth(?:entication)? code|login code|access code|\d[- ]digit code|pin(?: code| number)?|password|passcode)\b/g,
        /\b(?:send|give|tell|text|forward|read)\s+(?:it\s+)?(?:me|us)\b[^.!?\n]{0,15}?\b(?:the|this|that|your|ur)\s+(?:\d[- ]digit\s+)?code\b/g,
        /\b(?:send|forward|give)\b[^.!?\n]{0,15}?\b(?:the|this|that|your)\s+code\b[^.!?\n]{0,15}?\b(?:to|back to)\s+(?:me|us|this number)\b/g,
        /\b(?:code|otp)\b[^.!?\n]{0,40}?\b(?:by mistake|accidentally)\b/g,
        /\b(?:gui|cung cap|doc|nhap|bao|xac nhan|chuyen|cho (?:em|toi|minh|anh|chi|chung toi|ben em|nhan vien))\b[^.!?\n]{0,40}?\b(?:ma otp|otp|ma xac (?:thuc|nhan|minh)|mat khau|ma pin|ma bao mat|ma kich hoat|ma giao dich)\b/g
      ]
    },
    {
      id: 'ask-card', cat: 'credentials', w: 30,
      re: [/\b(?:cvv|cvc|card number|card details|card info(?:rmation)?|expiry date|expiration date|full card|so the|ma cvv|ma cvc|thong tin the|ngay het han the)\b/g]
    },
    {
      id: 'ask-login', cat: 'credentials', w: 30, negatable: true,
      re: [/\b(?:send|give|share|provide|confirm|enter|update)\b[^.!?\n]{0,30}?\b(?:username and password|login details|login credentials|bank login|online banking (?:details|login|password)|apple id password|thong tin dang nhap|tai khoan va mat khau|ten dang nhap)\b/g]
    },
    {
      id: 'ask-identity', cat: 'credentials', w: 15,
      re: [/\b(?:cccd|can cuoc|cmnd|chung minh nhan dan|sinh trac hoc|xac thuc khuon mat|chup (?:anh )?(?:khuon mat|chan dung|2 mat)|quay video khuon mat|passport (?:number|photo|scan)|photo of your (?:id|passport)|id card|selfie|social security number|ssn)\b/g]
    },
    {
      id: 'urgency', cat: 'urgency', w: 15,
      re: [
        /\b(?:urgent(?:ly)?|immediately|right away|act now|asap|final (?:notice|warning|reminder)|last (?:chance|warning|notice)|time[- ]sensitive|expires? (?:today|tonight|soon|in \d+)|within (?:the next )?\d+ ?(?:hours?|hrs?|h|minutes?|mins?|days?)|in the next \d+ ?(?:hours?|minutes?)|(?:by|before) (?:\d{1,2}(?::\d{2})? ?(?:am|pm)|midnight|end of (?:the )?day)(?: today| tonight)?|today only)\b/g,
        /\b(?:thong bao khan|khan cap|ngay lap tuc|lap tuc|gap rut|can gap|trong (?:vong )?\d+ ?(?:h|gio|tieng|phut|ngay)(?: toi)?|truoc \d{1,2} ?(?:h|gio)|han chot|thong bao (?:cuoi|lan cuoi)|lan cuoi)\b/g
      ]
    },
    {
      id: 'threat', cat: 'urgency', w: 20,
      re: [
        /\b(?:will be (?:suspended|locked|blocked|closed|terminated|disabled|deleted|cancel+ed|restricted|frozen|arrested|prosecuted)|(?:has|have) been (?:suspended|locked|blocked|limited|restricted|frozen|compromised|disabled|flagged)|(?:to )?avoid (?:suspension|closure|deactivation|penalt(?:y|ies)|late fees?|legal action|arrest|being charged)|(?:permanent(?:ly)?|account) (?:suspension|closure|suspended|closed|deleted|deactivat(?:ed|ion))|suspension of your|legal action|arrest warrant|be arrested|lawsuit|late fee|penalt(?:y|ies)|fined)\b/g,
        /\b(?:bi (?:khoa|tam khoa|dong bang|dinh chi|vo hieu hoa|xoa|cat|ngung|phat|truy to|khoi to|bat|thu hoi)|khoa tai khoan|tam khoa|dinh chi|cat dien|ngung cung cap|truy cuu trach nhiem|khoi to|bat giam|lenh bat|xu phat|phat (?:hanh chinh|tien|nguoi)|vi pham phap luat|lien quan (?:den|toi) (?:mot )?(?:vu an|duong day|vu viec|rua tien|ma tuy|toi pham))\b/g
      ]
    },
    {
      id: 'authority', cat: 'impersonation', w: 15,
      re: [
        /\b(?:police|sheriff|fbi|interpol|federal agent|irs|tax (?:office|department|authority|agency)|hmrc|customs(?: office| department)?|court|judge|prosecutor|immigration|social security(?: administration)?|government agency|ministry)\b/g,
        /\b(?:cong an|co quan (?:cong an|dieu tra|thue|chuc nang)|vien kiem sat|toa an|bo cong an|canh sat|cuc thue|chi cuc thue|tong cuc thue|hai quan|bao hiem xa hoi|bhxh|thanh tra|cuc canh sat)\b/g
      ]
    },
    {
      id: 'brand', cat: 'impersonation', w: 5,
      re: [
        /\b(?:bank|paypal|amazon|apple(?: id)?|icloud|netflix|microsoft|office ?365|google|gmail|facebook|instagram|usps|fedex|dhl|royal mail|post office)\b/g,
        /\b(?:ngan hang|vietcombank|vcb|techcombank|bidv|vietinbank|agribank|mb ?bank|vpbank|acb|sacombank|tpbank|momo|zalopay|shopee|lazada|tiki|dien luc|evn|vnpost|buu dien|giao hang nhanh|giao hang tiet kiem|ghn|ghtk|viettel|vinaphone|mobifone|vneid)\b/g
      ]
    },
    {
      id: 'money', cat: 'money', w: 25,
      re: [
        /\b(?:wire (?:the )?(?:money|funds|transfer)|bank transfer|transfer (?:the |your )?(?:money|funds|balance)|send (?:the )?(?:money|funds|cash|payment)|pay (?:now|today|immediately|by|online|a (?:small )?fee|the (?:balance|amount|fee|fine|outstanding)|your (?:balance|outstanding))|(?:small|processing|release|clearance|handling|delivery|redelivery|customs|unlock(?:ing)?|activation|verification|withdrawal) fee|outstanding (?:balance|amount|payment)|unpaid (?:balance|bill|invoice|amount)|need to pay|help (?:me )?pay|zelle|venmo|cash ?app|western union|moneygram)\b/g,
        /\b(?:transfer|send|pay)\s+(?:\$|usd\s?)\d/g,
        /\b(?:vui long|hay|yeu cau|can|phai|de nghi|xin|lam on|nho)\b[^.!?\n]{0,30}?\b(?:chuyen (?:khoan|tien)|nap (?:tien|them)|dong (?:phi|tien)|thanh toan|tra (?:phi|tien)|gui tien|ung tien)\b/g,
        /\b(?:chuyen (?:toan bo|het|tat ca)(?: so)? (?:tien|so du)|chuyen (?:khoan|tien) (?:vao|cho|den|toi|qua|sang) (?:tai khoan|stk|so tai khoan|tk)|phi (?:xu ly|giao hang|van chuyen|ship|ho so|bao hiem|kich hoat|rut tien|mo khoa|giai ngan)|tien (?:coc|dat coc|ky quy)|ky quy|no cuoc|thanh toan (?:ngay|tai|qua|truoc))\b/g
      ]
    },
    {
      id: 'safe-account', cat: 'money', w: 30,
      re: [/\b(?:safe account|secure account|holding account|protected account|tai khoan (?:an toan|tam giu|chuyen dung|phong toa|cua co quan (?:dieu tra|cong an)))\b/g]
    },
    {
      id: 'unusual-payment', cat: 'money', w: 25,
      re: [/\b(?:gift ?cards?|itunes cards?|google play cards?|steam cards?|apple gift cards?|bitcoin|btc|usdt|tether|crypto(?:currency)?|ethereum|wallet address|the cao|ma the cao|tien ao|tien dien tu|tien so)\b/g]
    },
    {
      id: 'prize', cat: 'too-good', w: 20,
      re: [
        /\b(?:you(?:'ve| have)? (?:won|been selected|been chosen)|you are (?:a|the|our) (?:lucky )?winner|congratulations|claim (?:your|the|a) (?:prize|reward|gift|bonus|winnings)|free (?:gift|iphone|prize|reward)|lucky draw|lottery|jackpot|(?:reward|loyalty) points (?:expire|expiring|will expire))\b/g,
        /\b(?:trung thuong|chuc mung (?:ban|quy khach|anh|chi)|qua tang|nhan thuong|giai thuong|phan thuong|boc tham|may man|tri an khach hang|nhan qua|da duoc chon)\b/g
      ]
    },
    {
      id: 'refund', cat: 'too-good', w: 15,
      re: [/\b(?:refund|reimburse(?:ment)?|overpaid|overpayment|tax rebate|compensation|hoan tien|hoan phi|boi thuong|hoan thue|tien thua)\b/g]
    },
    {
      id: 'job', cat: 'too-good', w: 25,
      re: [
        /\b(?:work from home|remote (?:part[- ]time )?job|part[- ]time (?:job|work|position)|no experience (?:needed|required)|daily (?:pay|salary|income)|easy money|simple (?:online )?tasks?|online tasks?|like (?:and|&) (?:follow|subscribe|review)|rate (?:products|hotels|apps)|review products|boost (?:orders|sales|products)|data optimi[sz]ation)\b/g,
        /\b(?:viec nhe luong cao|lam viec (?:tai nha|online)|cong tac vien|ctv|chot don|lam nhiem vu|hoa hong|thu nhap (?:cao|hap dan)|kiem tien (?:online|tai nha|de dang)|tuyen ctv|like video|tha tim|danh gia san pham|tang tuong tac)\b/g
      ]
    },
    {
      id: 'easy-money', cat: 'too-good', w: 15,
      re: [
        /\b(?:earn|make|get paid|income(?: of)?|salary(?: of)?|thu nhap|kiem|luong)\b[^.!?\n]{0,25}?(?:\$|usd|vnd|€|£)?\s?\d[\d,.]*\s?(?:k|usd|\$|vnd|trieu|tr|d)?(?:\s?(?:-|to|den)\s?(?:\$|usd)?\s?\d[\d,.]*\s?(?:k|usd|\$|vnd|trieu|tr|d)?)?\s?(?:\/|per|a|an|each|moi|1|mot)\s?(?:day|hour|hr|week|ngay|gio|tieng|tuan)\b/g,
        /\b(?:guaranteed (?:returns?|profits?|income)|double your (?:money|investment)|\d+\s?% (?:profit|return|interest|lai)(?: (?:daily|per day|a day|weekly|moi ngay))?|risk[- ]free (?:investment|profit)|cam ket (?:loi nhuan|lai)|loi nhuan (?:cao|\d+\s?%)|lai suat (?:cao|\d+\s?%)|nhan doi (?:so )?tien)\b/g
      ]
    },
    {
      id: 'delivery', cat: 'impersonation', w: 15,
      re: [
        /\b(?:package|parcel|shipment|delivery|order)\b[^.!?\n]{0,60}?\b(?:failed|unsuccessful|on hold|held|could not be delivered|couldn'?t be delivered|unable to (?:be )?deliver(?:ed)?|incomplete address|invalid address|update (?:your )?(?:address|details)|reschedule|returned to sender|will be returned)\b/g,
        /\b(?:don hang|buu kien|buu pham|kien hang|goi hang)\b[^.!?\n]{0,60}?\b(?:that bai|bi giu|tam giu|khong the giao|chua (?:the )?giao|cap nhat dia chi|sai dia chi|thieu dia chi|hoan tra|bi hoan|cho xu ly)\b/g
      ]
    },
    {
      id: 'toll', cat: 'impersonation', w: 15,
      re: [/\b(?:unpaid tolls?|toll (?:balance|violation|charges?|notice|bill|services)|outstanding tolls?)\b/g]
    },
    {
      id: 'account-problem', cat: 'impersonation', w: 15,
      re: [
        /\b(?:unusual (?:activity|sign[- ]?in|login|transaction)|suspicious (?:activity|sign[- ]?in|login|transaction|charge)|verify your (?:account|identity|information|details|payment)|confirm your (?:account|identity|details|information|payment)|update your (?:payment|billing|account|details|information|card)|payment (?:failed|declined|was unsuccessful|could not be processed)|unauthori[sz]ed (?:transaction|charge|purchase|access)|security alert)\b/g,
        /\b(?:xac (?:minh|thuc) (?:tai khoan|thong tin|danh tinh|lai)|cap nhat (?:thong tin|tai khoan|sinh trac|du lieu)|giao dich (?:bat thuong|dang ngo)|dang nhap (?:bat thuong|tu thiet bi la)|tai khoan (?:cua (?:quy khach|ban) )?(?:co dau hieu|bi xam nhap|bat thuong)|dong bo (?:thong tin|du lieu|dinh danh|vneid)|chuan hoa (?:thong tin|du lieu)|kich hoat lai)\b/g
      ]
    },
    {
      id: 'move-channel', cat: 'channel', w: 15,
      re: [
        /\b(?:on|via|through|add me on|text me on|message me on|chat (?:with \w+ )?on|contact (?:me|us|him|her|our \w+) (?:on|via|at)|switch to|move to)\s+(?:whatsapp|telegram|signal|wechat|line|kakaotalk|viber)\b/g,
        /\b(?:whatsapp|telegram)\s*(?::|\+|number|id\b|@)/g,
        /\b(?:ket ban|add|nhan tin|lien he|chat|inbox|ib)\s+(?:qua\s+)?(?:zalo|telegram|whatsapp|viber)\b/g,
        /\b(?:zalo|telegram)\s*(?::|@|\d)/g
      ]
    },
    {
      id: 'install-app', cat: 'channel', w: 30,
      re: [
        /\b(?:download|install|open)\b[^.!?\n]{0,40}?\b(?:apk|app from (?:this|the) link|application from|anydesk|teamviewer|rustdesk|quick ?support|remote (?:access|support|desktop) (?:app|tool|software))\b/g,
        /\.apk\b|\b(?:anydesk|teamviewer|rustdesk|ultraviewer|quick ?support|screen ?shar(?:e|ing))\b/g,
        /\b(?:tai|cai dat|cai)\b[^.!?\n]{0,30}?\b(?:ung dung|app|phan mem|apk)\b[^.!?\n]{0,30}?\b(?:theo (?:link|duong dan)|tai (?:link|duong dan)|qua (?:link|duong dan)|tu link|link (?:sau|duoi|ben duoi))\b/g
      ]
    },
    {
      id: 'secrecy', cat: 'secrecy', w: 20,
      re: [
        /\b(?:don'?t tell (?:anyone|anybody|your (?:family|parents|bank|friends))|do not tell (?:anyone|anybody|your (?:family|parents|bank|friends))|keep (?:this|it) (?:a )?(?:secret|confidential|between us)|do not (?:inform|contact|call) (?:the bank|your bank|anyone|the police|your family))\b/g,
        /\b(?:giu bi mat|bao mat tuyet doi|khong (?:duoc )?(?:tiet lo|noi|ke|bao)(?: (?:chuyen|viec) nay)? (?:voi|cho) (?:ai|bat ky ai|nguoi than|gia dinh|nguoi nha)|khong de (?:nguoi khac|nguoi nha|gia dinh) biet)\b/g
      ]
    },
    {
      id: 'family-emergency', cat: 'impersonation', w: 30,
      re: [
        /\b(?:hi (?:mum|mom|dad|mama|papa)|(?:mum|mom|dad),? (?:it'?s|this is) me|my new number|(?:lost|broke|dropped|smashed) my phone|i'?m in (?:trouble|hospital|jail|the hospital)|had an accident|need money (?:urgently|now|asap|right now))\b/g,
        /\b(?:so moi cua (?:con|em|anh|chi|minh)|con doi so|(?:con|em) (?:bi|dang o|o) (?:cap cuu|benh vien|cong an|don cong an)|mat dien thoai|hong dien thoai|vay tam|can tien gap|chuyen gap)\b/g
      ]
    },
    {
      id: 'generic-greeting', cat: 'impersonation', w: 5,
      re: [/\b(?:dear (?:customer|user|client|valued customer|account holder|member|sir(?:\/| or )madam))\b/g]
    }
  ];

  // "Never share this code" — a negation right before the verb cancels the match.
  const NEG_BEFORE_RE = /(?:\bdo not|\bdon'?t|\bdont|\bnever|\bkhong(?: bao gio)?(?: duoc)?|\bkhong nen|\bdung|\bcam|\btuyet doi khong)\s+(?:\w+\s+)?$/;
  function isNegated(norm, index) {
    return NEG_BEFORE_RE.test(norm.slice(Math.max(0, index - 32), index));
  }

  /* ------------------------------------------------------------------ */
  /* 3. Link inspection                                                  */
  /* ------------------------------------------------------------------ */

  // Multi-part public suffixes (subset of the Public Suffix List).
  const MULTI_SUFFIXES = new Set([
    'com.vn', 'net.vn', 'org.vn', 'edu.vn', 'gov.vn', 'ac.vn', 'biz.vn', 'info.vn', 'name.vn', 'pro.vn', 'health.vn', 'int.vn', 'id.vn', 'io.vn',
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'nhs.uk',
    'com.au', 'net.au', 'org.au', 'gov.au', 'edu.au', 'co.nz', 'govt.nz', 'org.nz', 'ac.nz',
    'co.jp', 'ne.jp', 'or.jp', 'go.jp', 'ac.jp', 'com.sg', 'gov.sg', 'edu.sg', 'org.sg', 'net.sg',
    'co.in', 'gov.in', 'org.in', 'net.in', 'com.cn', 'gov.cn', 'net.cn', 'org.cn', 'com.br', 'gov.br',
    'co.za', 'co.kr', 'com.my', 'com.ph', 'co.th', 'go.th', 'in.th', 'co.id', 'go.id', 'com.hk', 'com.tw', 'gc.ca',
    'com.mx', 'com.tr', 'com.ar', 'com.eg', 'com.sa', 'com.pk', 'com.ng', 'com.kh', 'com.la'
  ]);

  // Free website hosts: anyone can make "bank-login.example-host.app" in minutes.
  const FREE_HOSTS = new Set([
    'github.io', 'web.app', 'firebaseapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'blogspot.com',
    'wixsite.com', 'weebly.com', '000webhostapp.com', 'glitch.me', 'herokuapp.com', 'azurewebsites.net', 'appspot.com',
    'repl.co', 'onrender.com', 'surge.sh', 'ngrok-free.app', 'ngrok.io', 'trycloudflare.com', 'webflow.io', 'framer.website',
    'square.site', 'mystrikingly.com', 'godaddysites.com', 'carrd.co', 'notion.site'
  ]);
  const USER_CONTENT_HOSTS = new Set(['sites.google.com', 'forms.gle', 'docs.google.com', 'drive.google.com', 'bit.ly']);

  const SHORTENERS = new Set([
    'bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rebrand.ly', 's.id', 'rb.gy',
    'shorturl.at', 'tiny.cc', 't.ly', 'v.gd', 'x.co', 'u.to', 'qrco.de', 'shorte.st', 'adf.ly', 'bl.ink', 'short.io', 'tiny.one',
    'urlz.fr', 'clck.ru', 'lnkd.in', 'trib.al', 'linktr.ee', 'hyperurl.co', 'surl.li', 'gg.gg', 'shrtco.de', 'rotf.lol'
  ]);

  // TLDs that are cheap and frequently abused in phishing waves.
  const RISKY_TLDS = new Set([
    'xyz', 'top', 'click', 'link', 'live', 'shop', 'online', 'site', 'buzz', 'icu', 'cyou', 'rest', 'monster', 'quest', 'sbs',
    'cfd', 'bond', 'vip', 'win', 'loan', 'work', 'support', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw', 'ws', 'cam', 'lol', 'mom',
    'fun', 'zip', 'mov', 'beauty', 'hair', 'skin', 'makeup', 'autos', 'boats', 'yachts', 'motorcycles', 'homes', 'top'
  ]);

  const GOV_SUFFIXES = ['gov', 'mil', 'gov.vn', 'gov.uk', 'gov.au', 'gc.ca', 'gov.sg', 'govt.nz', 'gov.in', 'go.jp', 'go.th', 'go.id', 'gov.cn', 'gov.br', 'europa.eu'];
  const GOV_WORDS = new Set(['gov', 'govt', 'chinhphu', 'dichvucong', 'congan', 'bocongan', 'vneid', 'thue', 'tongcucthue', 'irs', 'hmrc']);

  // Known official domains (a short list — if a brand's real domain is missing,
  // we say "not on our list", never "fake").
  const BRANDS = [
    { name: 'PayPal', keys: ['paypal'], domains: ['paypal.com', 'paypal.me', 'paypalobjects.com'] },
    { name: 'Amazon', keys: ['amazon'], domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.it', 'amazon.es', 'amazon.ca', 'amazon.com.au', 'amazon.co.jp', 'amazon.in', 'amazon.sg', 'amazon.com.br', 'amazon.com.mx', 'amazon.nl', 'amazon.se', 'amazon.pl', 'amazon.ae', 'amazon.sa', 'amazon.com.tr', 'amazonaws.com', 'amazon.jobs', 'a.co', 'amzn.to', 'amzn.com'] },
    { name: 'Apple', keys: ['apple', 'icloud', 'appleid'], domains: ['apple.com', 'icloud.com', 'me.com', 'apple.co'] },
    { name: 'Netflix', keys: ['netflix'], domains: ['netflix.com', 'netflix.net'] },
    { name: 'Microsoft', keys: ['microsoft', 'office365'], domains: ['microsoft.com', 'office.com', 'live.com', 'outlook.com', 'hotmail.com', 'microsoftonline.com', 'office365.com', 'aka.ms', 'xbox.com', 'bing.com', 'msn.com', 'skype.com'] },
    { name: 'Google', keys: ['google', 'gmail'], domains: ['google.com', 'google.com.vn', 'google.co.uk', 'gmail.com', 'goo.gl', 'g.co', 'youtube.com', 'googleusercontent.com', 'googleapis.com', 'gstatic.com', 'forms.gle', 'withgoogle.com'] },
    { name: 'Facebook / Instagram / WhatsApp', keys: ['facebook', 'instagram', 'whatsapp'], domains: ['facebook.com', 'fb.com', 'fb.me', 'instagram.com', 'whatsapp.com', 'wa.me', 'meta.com', 'messenger.com'] },
    { name: 'USPS', keys: ['usps'], domains: ['usps.com', 'usps.gov'] },
    { name: 'FedEx', keys: ['fedex'], domains: ['fedex.com'] },
    { name: 'DHL', keys: ['dhl'], domains: ['dhl.com', 'dhl.de'] },
    { name: 'UPS', keys: ['ups'], domains: ['ups.com'] },
    { name: 'Royal Mail', keys: ['royalmail'], domains: ['royalmail.com'] },
    { name: 'Vietcombank', keys: ['vietcombank', 'vcb'], domains: ['vietcombank.com.vn'] },
    { name: 'Techcombank', keys: ['techcombank'], domains: ['techcombank.com', 'techcombank.com.vn'] },
    { name: 'BIDV', keys: ['bidv'], domains: ['bidv.com.vn'] },
    { name: 'VietinBank', keys: ['vietinbank'], domains: ['vietinbank.vn'] },
    { name: 'Agribank', keys: ['agribank'], domains: ['agribank.com.vn'] },
    { name: 'MB Bank', keys: ['mbbank'], domains: ['mbbank.com.vn'] },
    { name: 'VPBank', keys: ['vpbank'], domains: ['vpbank.com.vn'] },
    { name: 'ACB', keys: ['acb'], domains: ['acb.com.vn'] },
    { name: 'Sacombank', keys: ['sacombank'], domains: ['sacombank.com.vn'] },
    { name: 'MoMo', keys: ['momo'], domains: ['momo.vn'] },
    { name: 'ZaloPay', keys: ['zalopay'], domains: ['zalopay.vn'] },
    { name: 'Shopee', keys: ['shopee'], domains: ['shopee.vn', 'shopee.com', 'shopee.sg', 'shopee.co.id', 'shopee.com.my', 'shopee.ph', 'shopee.co.th', 'shopee.tw', 'shopee.com.br'] },
    { name: 'Lazada', keys: ['lazada'], domains: ['lazada.vn', 'lazada.com', 'lazada.sg', 'lazada.co.id', 'lazada.com.my', 'lazada.com.ph', 'lazada.co.th'] },
    { name: 'EVN (Vietnam Electricity)', keys: ['evn'], domains: ['evn.com.vn'] },
    { name: 'Vietnam Post', keys: ['vnpost'], domains: ['vnpost.vn'] }
  ];

  const TLD_WORDS = new Set([
    'com', 'net', 'org', 'info', 'biz', 'io', 'co', 'me', 'app', 'dev', 'ai', 'gov', 'edu', 'mil', 'int', 'xyz', 'top', 'site', 'online',
    'shop', 'store', 'club', 'live', 'link', 'click', 'buzz', 'icu', 'cyou', 'rest', 'monster', 'quest', 'sbs', 'cfd', 'bond', 'vip',
    'win', 'loan', 'work', 'support', 'today', 'world', 'life', 'fun', 'space', 'tech', 'website', 'email', 'services', 'center',
    'digital', 'network', 'solutions', 'agency', 'news', 'blog', 'page', 'cloud', 'host', 'pro', 'mobi', 'name', 'asia', 'cam', 'lol',
    'mom', 'beauty', 'hair', 'skin', 'makeup', 'autos', 'boats', 'homes', 'tel', 'travel', 'jobs', 'bank', 'finance', 'money', 'pay',
    'help', 'care', 'run', 'ltd', 'group', 'company', 'zone', 'one', 'plus', 'global', 'team', 'social', 'media', 'games', 'land',
    'promo', 'deals', 'sale', 'gift', 'gifts', 'bet', 'casino', 'poker', 'trade', 'market', 'exchange', 'capital', 'credit', 'cash'
  ]);

  // Words that look like domains but almost never are in a text message.
  const FILE_EXT_WORDS = new Set(['zip', 'mov']);

  const SCHEME_URL_RE = /\b(?:https?|hxxps?):\/\/[^\s<>"'`]+/gi;
  const BARE_URL_RE = /(?:^|[^\w@.\/-])((?:www\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})(?::\d{2,5})?(?:[\/?#][^\s<>"'`]*)?)/gi;
  const TRAILING_PUNCT_RE = /[.,;:!?'"»…)\]}>]+$/;

  function trimUrl(raw) {
    let s = raw;
    while (TRAILING_PUNCT_RE.test(s)) {
      const last = s[s.length - 1];
      if (last === ')' && (s.match(/\(/g) || []).length >= (s.match(/\)/g) || []).length) break;
      s = s.slice(0, -1);
    }
    return s;
  }

  /** Find links in the original text (with and without http://). */
  function extractUrls(text) {
    const found = [];
    const taken = [];
    const overlaps = (a, b) => taken.some(([s, e]) => a < e && b > s);
    let m;
    SCHEME_URL_RE.lastIndex = 0;
    while ((m = SCHEME_URL_RE.exec(text))) {
      const raw = trimUrl(m[0]);
      const start = m.index;
      const end = start + raw.length;
      found.push({ raw, start, end, hasScheme: true });
      taken.push([start, end]);
    }
    BARE_URL_RE.lastIndex = 0;
    while ((m = BARE_URL_RE.exec(text))) {
      const raw = trimUrl(m[1]);
      const start = m.index + m[0].length - m[1].length;
      const end = start + raw.length;
      if (overlaps(start, end)) continue;
      const host = raw.split(/[\/?#:]/)[0].toLowerCase();
      const tld = host.split('.').pop();
      const isKnownTld = /^xn--/.test(tld) || tld.length === 2 || TLD_WORDS.has(tld);
      if (!isKnownTld) continue;
      if (FILE_EXT_WORDS.has(tld) && !/^www\./i.test(raw)) continue;
      if (/^\d+(\.\d+)*$/.test(host.replace(/\.[a-z]+$/, '')) && tld.length > 2) continue;
      found.push({ raw, start, end, hasScheme: false });
      taken.push([start, end]);
    }
    return found.sort((a, b) => a.start - b.start);
  }

  /** Split a hostname into subdomains, registrable domain and public suffix. */
  function splitHost(host) {
    const labels = host.split('.').filter(Boolean);
    for (let n = 3; n >= 2; n--) {
      if (labels.length > n) {
        const suffix = labels.slice(-n).join('.');
        if (MULTI_SUFFIXES.has(suffix) || FREE_HOSTS.has(suffix)) {
          return { suffix, registrable: labels.slice(-(n + 1)).join('.'), sub: labels.slice(0, -(n + 1)), freeHost: FREE_HOSTS.has(suffix) };
        }
      }
    }
    if (labels.length <= 2) return { suffix: labels[labels.length - 1] || '', registrable: labels.join('.'), sub: [], freeHost: false };
    return { suffix: labels[labels.length - 1], registrable: labels.slice(-2).join('.'), sub: labels.slice(0, -2), freeHost: false };
  }

  // Punycode decoder (RFC 3492) so "xn--pple-43d.com" can be shown as "аpple.com".
  function punycodeDecode(input) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    const output = [];
    let n = 128, i = 0, bias = 72;
    let basic = input.lastIndexOf('-');
    if (basic < 0) basic = 0;
    for (let j = 0; j < basic; j++) output.push(input.charCodeAt(j));
    const adapt = (delta, numPoints, firstTime) => {
      let k = 0;
      delta = firstTime ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin));
      return Math.floor(k + ((base - tMin + 1) * delta) / (delta + skew));
    };
    const digitOf = (c) => (c >= 48 && c < 58 ? c - 22 : c >= 65 && c < 91 ? c - 65 : c >= 97 && c < 123 ? c - 97 : base);
    for (let index = basic > 0 ? basic + 1 : 0; index < input.length;) {
      const oldi = i;
      for (let w = 1, k = base; ; k += base) {
        if (index >= input.length) throw new Error('bad punycode');
        const digit = digitOf(input.charCodeAt(index++));
        if (digit >= base) throw new Error('bad punycode');
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const out = output.length + 1;
      bias = adapt(i - oldi, out, oldi === 0);
      n += Math.floor(i / out);
      i %= out;
      output.splice(i++, 0, n);
    }
    return String.fromCodePoint(...output);
  }

  function toUnicodeHost(host) {
    return host.split('.').map((label) => {
      if (!label.startsWith('xn--')) return label;
      try { return punycodeDecode(label.slice(4)); } catch (e) { return label; }
    }).join('.');
  }

  // Undo common character swaps: paypa1 → paypal, vietcornbank → vietcombank.
  function deconfuse(s) {
    let t = '';
    for (const ch of s) t += CONFUSABLES[ch] || ch;
    return t.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
      .replace(/rn/g, 'm').replace(/vv/g, 'w')
      .replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/\$/g, 's');
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      for (let j = 1; j <= b.length; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
      prev = cur;
    }
    return prev[b.length];
  }

  function hostTokens(host) {
    return host.split(/[^a-z0-9]+/).flatMap((t) => t.split(/(?<=[a-z])(?=\d)|(?<=\d)(?=[a-z])/)).filter(Boolean);
  }

  function isOfficial(host, registrable, domains) {
    return domains.some((d) => registrable === d || host === d || host.endsWith('.' + d));
  }

  function isGovHost(host) {
    return GOV_SUFFIXES.some((s) => host === s || host.endsWith('.' + s));
  }

  /** Inspect one link and return what is wrong (or reassuring) about it. */
  function inspectUrl(raw) {
    let s = raw.replace(/^hxxp/i, 'http');
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'http://' + s;
    let u;
    try { u = new URL(s); } catch (e) { return { raw, host: null, flags: [], valid: false }; }
    const host = u.hostname.toLowerCase().replace(/\.$/, '');
    const unicodeHost = toUnicodeHost(host);
    const flags = [];
    const add = (id, detail) => flags.push(Object.assign({ id }, detail || {}));
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
    const parts = isIp ? { suffix: '', registrable: host, sub: [], freeHost: false } : splitHost(host);
    const authority = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[\/?#]/)[0];

    if (authority.includes('@')) add('link-userinfo', { shown: authority.split('@')[0] });
    if (isIp) add('link-ip');
    if (host.split('.').some((l) => l.startsWith('xn--'))) add('link-punycode', { unicode: unicodeHost });
    if (SHORTENERS.has(parts.registrable) || SHORTENERS.has(host)) add('link-shortener');
    if (!isIp && RISKY_TLDS.has(parts.suffix)) add('link-tld', { tld: '.' + parts.suffix });
    if (parts.freeHost || USER_CONTENT_HOSTS.has(host)) add('link-free-host', { hostBase: parts.freeHost ? parts.suffix : host });
    if (!isIp && parts.sub.length >= 3) add('link-many-subdomains');
    if (/^http:/i.test(s) && raw.toLowerCase().startsWith('http:')) add('link-http');

    let brand = null;
    const gov = !isIp && isGovHost(host);
    if (!isIp) {
      // "Mentions" uses the address as written; "looks like" also undoes
      // character swaps (paypa1 → paypal, vietcornbank → vietcombank, Cyrillic а → a).
      const rawHost = unicodeHost.toLowerCase();
      const rawSquashed = rawHost.replace(/[^a-z0-9]/g, '');
      const rawTokens = hostTokens(rawHost);
      const plain = deconfuse(unicodeHost);
      const squashed = plain.replace(/[^a-z0-9]/g, '');
      const tokens = hostTokens(plain);
      const regLabel = deconfuse(toUnicodeHost(parts.registrable).split('.')[0]);
      const labelParts = [regLabel].concat(regLabel.split('-')).filter((p) => p.length >= 3);
      const mentions = (keys, sq, tk) => keys.some((k) => (k.length >= 6 ? sq.includes(k) : tk.includes(k)));

      for (const b of BRANDS) {
        const official = isOfficial(host, parts.registrable, b.domains);
        if (official) { brand = { name: b.name, official: true, domain: parts.registrable }; break; }
        if (mentions(b.keys, rawSquashed, rawTokens)) {
          brand = { name: b.name, official: false, realDomain: b.domains[0] };
          add('link-brand-mismatch', { brand: b.name, realDomain: b.domains[0], actual: parts.registrable });
          break;
        }
        if (mentions(b.keys, squashed, tokens)) {
          brand = { name: b.name, official: false, realDomain: b.domains[0] };
          add('link-lookalike', { brand: b.name, realDomain: b.domains[0], actual: parts.registrable });
          break;
        }
        const looksLike = b.keys.some((k) => k.length >= 5 && labelParts.some((p) => {
          if (p === k) return false;
          const d = levenshtein(p, k);
          return (k.length >= 6 && d <= 2 && Math.abs(p.length - k.length) <= 2) || (k.length === 5 && d <= 1);
        }));
        if (looksLike) {
          brand = { name: b.name, official: false, realDomain: b.domains[0] };
          add('link-lookalike', { brand: b.name, realDomain: b.domains[0], actual: parts.registrable });
          break;
        }
      }
      if (gov) {
        add('link-gov-official');
      } else if (tokens.some((t) => GOV_WORDS.has(t)) && !(brand && brand.official)) {
        add('link-fake-gov', { actual: parts.registrable });
      }
      if (brand && brand.official) add('link-official', { brand: brand.name });
    }

    const risky = flags.some((f) => LINK_FLAGS[f.id].w > 0);
    return {
      raw, valid: true, host, unicodeHost, isIp,
      registrable: parts.registrable, suffix: parts.suffix, subdomains: parts.sub,
      brand, gov, flags, risky,
      defanged: defang(raw)
    };
  }

  /** Make a link safe to display: https://evil.top → hxxps://evil[.]top */
  function defang(url) {
    return url.replace(/^http/i, (m) => (m[0] === 'H' ? 'HXXP' : 'hxxp')).replace(/\./g, '[.]');
  }

  /* ------------------------------------------------------------------ */
  /* 4. Explanations (English + Vietnamese)                              */
  /* ------------------------------------------------------------------ */

  const LINK_FLAGS = {
    'link-brand-mismatch': { cat: 'link', w: 35 },
    'link-lookalike': { cat: 'link', w: 35 },
    'link-fake-gov': { cat: 'link', w: 35 },
    'link-punycode': { cat: 'link', w: 25 },
    'link-ip': { cat: 'link', w: 25 },
    'link-userinfo': { cat: 'link', w: 25 },
    'link-shortener': { cat: 'link', w: 15 },
    'link-tld': { cat: 'link', w: 15 },
    'link-free-host': { cat: 'link', w: 10 },
    'link-many-subdomains': { cat: 'link', w: 10 },
    'link-http': { cat: 'link', w: 5 },
    'link-official': { cat: 'good', w: -5 },
    'link-gov-official': { cat: 'good', w: -5 }
  };

  const TEXT = {
    'ask-code': {
      en: ['Asks for a one-time code or password', 'Codes sent by your bank or apps are the keys to your account. No real company, bank or government office will ever ask you to send one.'],
      vi: ['Đòi mã OTP hoặc mật khẩu', 'Mã OTP là chìa khóa tài khoản của bạn. Không ngân hàng, công ty hay cơ quan nhà nước nào yêu cầu bạn gửi mã này.']
    },
    'ask-card': {
      en: ['Asks for card details', 'Your card number, CVV or expiry date let someone spend your money. Real companies never ask for them by text or chat.'],
      vi: ['Hỏi thông tin thẻ', 'Số thẻ, mã CVV, ngày hết hạn đủ để kẻ gian tiêu tiền của bạn. Đơn vị thật không hỏi qua tin nhắn.']
    },
    'ask-login': {
      en: ['Asks for your login details', 'Anyone who has your username and password can take over your account.'],
      vi: ['Hỏi tài khoản đăng nhập', 'Ai có tên đăng nhập và mật khẩu đều có thể chiếm tài khoản của bạn.']
    },
    'ask-identity': {
      en: ['Asks for ID documents or a face scan', 'Photos of your ID or a face video can be used to open loans or bank accounts in your name.'],
      vi: ['Đòi giấy tờ tùy thân hoặc quét khuôn mặt', 'Ảnh CCCD, video khuôn mặt có thể bị dùng để vay tiền, mở tài khoản đứng tên bạn.']
    },
    urgency: {
      en: ['Rushes you', 'Scammers set short deadlines so you act before you think. Real organisations give you time.'],
      vi: ['Hối thúc bạn', 'Kẻ gian đặt hạn chót gấp để bạn hành động trước khi kịp suy nghĩ. Đơn vị thật luôn cho bạn thời gian.']
    },
    threat: {
      en: ['Threatens you', 'Threats of account closure, fines or arrest are designed to scare you into obeying.'],
      vi: ['Đe dọa bạn', 'Dọa khóa tài khoản, phạt tiền hay bắt giữ là để khiến bạn sợ và làm theo.']
    },
    authority: {
      en: ['Claims to be police, court or tax office', 'Authorities do not contact you by text or chat to settle cases or collect money.'],
      vi: ['Tự xưng công an, tòa án, cơ quan thuế', 'Cơ quan chức năng không làm việc hay thu tiền qua tin nhắn, cuộc gọi hay mạng xã hội.']
    },
    brand: {
      en: ['Uses a well-known company name', 'Big names (banks, delivery companies, tech brands) are borrowed to make messages look official.'],
      vi: ['Mượn tên công ty lớn', 'Tên ngân hàng, hãng giao hàng, công ty công nghệ thường bị mượn để tin nhắn trông chính thống.']
    },
    money: {
      en: ['Asks you to pay or move money', 'Asking for a payment, fee or transfer inside a message is the end goal of most scams.'],
      vi: ['Yêu cầu chuyển tiền hoặc trả phí', 'Đòi chuyển khoản, nộp phí ngay trong tin nhắn là mục tiêu cuối cùng của hầu hết vụ lừa.']
    },
    'safe-account': {
      en: ['Mentions a “safe account”', 'There is no such thing as a “safe” or “holding” account. Anyone telling you to move money into one is stealing it.'],
      vi: ['Nhắc tới “tài khoản an toàn/tạm giữ”', 'Không có “tài khoản an toàn” hay “tài khoản tạm giữ” nào cả. Ai bảo bạn chuyển tiền vào đó là đang lấy tiền của bạn.']
    },
    'unusual-payment': {
      en: ['Wants gift cards or crypto', 'Gift cards and crypto are untraceable and can’t be refunded — that’s why scammers want them.'],
      vi: ['Đòi thẻ cào hoặc tiền ảo', 'Thẻ cào, tiền ảo không truy vết và không hoàn lại được — vì thế kẻ gian rất thích.']
    },
    prize: {
      en: ['Promises a prize', 'If you didn’t enter a contest, you didn’t win one. “Prizes” usually come with a fee or a request for your details.'],
      vi: ['Báo trúng thưởng', 'Không tham gia thì không thể trúng. “Giải thưởng” thường đi kèm phí hoặc đòi thông tin cá nhân.']
    },
    refund: {
      en: ['Offers a refund or compensation', 'Unexpected refunds are bait: the “refund form” usually steals card or bank details.'],
      vi: ['Hứa hoàn tiền, bồi thường', 'Hoàn tiền bất ngờ là mồi nhử: “form hoàn tiền” thường để lấy thông tin thẻ, ngân hàng.']
    },
    job: {
      en: ['Too-easy job offer', 'Paid “tasks” like liking videos or rating products are the classic task scam: small payouts first, then you’re asked to deposit money.'],
      vi: ['Việc nhẹ lương cao', '“Nhiệm vụ” like video, chốt đơn, đánh giá sản phẩm là chiêu lừa quen thuộc: trả thưởng nhỏ trước, sau đó bắt nạp tiền.']
    },
    'easy-money': {
      en: ['Promises easy money', 'Guaranteed profits or high pay for little work are almost never real.'],
      vi: ['Hứa kiếm tiền dễ dàng', 'Cam kết lợi nhuận hay thu nhập cao mà không tốn công gần như luôn là giả.']
    },
    delivery: {
      en: ['Fake delivery problem', 'Delivery scams claim your parcel is stuck so you’ll tap a link and pay a small “fee”.'],
      vi: ['Báo lỗi giao hàng giả', 'Kẻ gian báo đơn hàng bị kẹt để bạn bấm link và trả một khoản “phí” nhỏ.']
    },
    toll: {
      en: ['Unpaid toll notice', 'Texts about unpaid tolls with a payment link are one of the most common scam waves.'],
      vi: ['Báo nợ phí cầu đường', 'Tin nhắn báo nợ phí cầu đường kèm link thanh toán là chiêu lừa rất phổ biến.']
    },
    'account-problem': {
      en: ['Says something is wrong with your account', '“Unusual activity” or “verify your account” messages push you to a fake login page.'],
      vi: ['Báo tài khoản có vấn đề', 'Tin báo “giao dịch bất thường”, “xác minh tài khoản” nhằm dẫn bạn tới trang đăng nhập giả.']
    },
    'move-channel': {
      en: ['Moves you to another chat app', 'Scammers move you to WhatsApp, Telegram or Zalo where they are harder to trace and report.'],
      vi: ['Rủ bạn sang ứng dụng chat khác', 'Kẻ gian kéo bạn sang Zalo, Telegram, WhatsApp để khó bị phát hiện và tố cáo.']
    },
    'install-app': {
      en: ['Asks you to install an app or share your screen', 'Apps from links (APK files) and remote-control tools can give strangers full control of your phone.'],
      vi: ['Bảo cài ứng dụng hoặc chia sẻ màn hình', 'Ứng dụng cài từ link (file APK) và phần mềm điều khiển từ xa có thể giúp người lạ chiếm quyền điện thoại.']
    },
    secrecy: {
      en: ['Tells you to keep it secret', 'Asking you not to tell family or your bank cuts you off from people who would spot the scam.'],
      vi: ['Bảo bạn giữ bí mật', 'Dặn không cho người nhà hay ngân hàng biết để không ai kịp ngăn bạn lại.']
    },
    'family-emergency': {
      en: ['“Family member” with a new number', 'A child or relative suddenly texting from a new number and needing money is a common impersonation trick.'],
      vi: ['“Người thân” đổi số, cần tiền gấp', 'Người thân bỗng nhắn từ số lạ và cần tiền gấp là chiêu giả danh rất phổ biến.']
    },
    'generic-greeting': {
      en: ['Generic greeting', 'Your bank knows your name. “Dear customer” means the message went out to thousands of people.'],
      vi: ['Lời chào chung chung', 'Ngân hàng biết tên bạn. Lời chào chung chung cho thấy tin được gửi hàng loạt.']
    },
    'hidden-chars': {
      en: ['Contains invisible characters', 'Hidden characters are inserted between letters to sneak past spam filters. Real messages don’t need them.'],
      vi: ['Có ký tự ẩn', 'Ký tự vô hình được chèn giữa các chữ để lách bộ lọc tin rác. Tin nhắn thật không cần thứ này.']
    },
    'mixed-script': {
      en: ['Uses look-alike letters', 'Some letters come from other alphabets (like Cyrillic “а”) to imitate a brand name.'],
      vi: ['Dùng chữ cái giả', 'Một số chữ được lấy từ bảng chữ cái khác (như chữ “а” tiếng Nga) để giả tên thương hiệu.']
    },
    'link-brand-mismatch': {
      en: ['Link pretends to be a brand', 'The link contains a company name, but it actually leads to a different website.'],
      vi: ['Link mạo danh thương hiệu', 'Đường link có tên công ty nhưng thực chất dẫn tới một trang web khác.']
    },
    'link-lookalike': {
      en: ['Look-alike website address', 'The address is spelled almost like a real brand (e.g. “paypa1”, “vietcornbank”) to fool a quick glance.'],
      vi: ['Tên miền nhái', 'Địa chỉ viết gần giống thương hiệu thật (như “paypa1”, “vietcornbank”) để lừa người đọc vội.']
    },
    'link-fake-gov': {
      en: ['Fake government link', 'The link looks governmental, but real government sites end in official domains like .gov or .gov.vn.'],
      vi: ['Link giả cơ quan nhà nước', 'Link trông giống trang nhà nước, nhưng trang thật luôn có đuôi chính thức như .gov.vn hoặc .gov.']
    },
    'link-punycode': {
      en: ['Link uses disguised letters', 'The web address uses characters from other alphabets that look like normal letters.'],
      vi: ['Link dùng chữ ngụy trang', 'Địa chỉ web dùng ký tự của bảng chữ cái khác trông giống chữ thường.']
    },
    'link-ip': {
      en: ['Link is a raw IP address', 'Real companies use names, not numbers like 203.0.113.5, for their websites.'],
      vi: ['Link là địa chỉ IP', 'Công ty thật dùng tên miền, không dùng dãy số như 203.0.113.5 cho website.']
    },
    'link-userinfo': {
      en: ['Link hides its real destination', 'Everything before “@” in a web address is ignored — the real site is what comes after it.'],
      vi: ['Link giấu điểm đến thật', 'Phần trước dấu “@” trong địa chỉ web bị bỏ qua — trang thật là phần phía sau.']
    },
    'link-shortener': {
      en: ['Shortened link', 'Short links hide where they go. Official alerts rarely use them.'],
      vi: ['Link rút gọn', 'Link rút gọn che giấu điểm đến. Thông báo chính thức hiếm khi dùng chúng.']
    },
    'link-tld': {
      en: ['Website ending often used by scams', 'Cheap endings like .top, .xyz or .icu are common in phishing campaigns.'],
      vi: ['Đuôi tên miền hay bị lạm dụng', 'Các đuôi rẻ như .top, .xyz, .icu thường xuất hiện trong các đợt lừa đảo.']
    },
    'link-free-host': {
      en: ['Link to a free website host', 'Anyone can build a page here in minutes. Banks and governments don’t host login pages on free site builders.'],
      vi: ['Link tới trang web miễn phí', 'Ai cũng có thể tạo trang ở đây trong vài phút. Ngân hàng, cơ quan nhà nước không dùng dịch vụ miễn phí.']
    },
    'link-many-subdomains': {
      en: ['Overly long web address', 'Stacking words before the real domain (secure.login.bank.example.top) makes a fake site look real.'],
      vi: ['Địa chỉ web dài bất thường', 'Chèn nhiều chữ trước tên miền thật (secure.login.bank.xyz.top) khiến trang giả trông như thật.']
    },
    'link-http': {
      en: ['Link is not encrypted', 'The link starts with http:// instead of https://.'],
      vi: ['Link không mã hóa', 'Link bắt đầu bằng http:// thay vì https://.']
    },
    'link-official': {
      en: ['Link goes to a known official website', 'Good sign — but a real link can still sit next to a fake phone number. Check the whole message.'],
      vi: ['Link tới trang chính thức đã biết', 'Dấu hiệu tốt — nhưng tin lừa vẫn có thể kèm link thật cạnh số điện thoại giả. Hãy xem cả tin nhắn.']
    },
    'link-gov-official': {
      en: ['Link goes to an official government domain', 'Good sign. Government domains (.gov, .gov.vn, .gov.uk) are hard for scammers to get.'],
      vi: ['Link tới tên miền chính phủ', 'Dấu hiệu tốt. Tên miền nhà nước (.gov.vn, .gov) rất khó bị kẻ gian sở hữu.']
    },
    'combo-authority-money': {
      en: ['Authority + money request', 'Police, courts and tax offices never ask you to transfer money to “prove your innocence”. This combination is almost always a scam.'],
      vi: ['Cơ quan chức năng + đòi tiền', 'Công an, tòa án, cơ quan thuế không bao giờ bắt chuyển tiền để “chứng minh trong sạch”. Kết hợp này gần như chắc chắn là lừa đảo.']
    },
    'combo-pressure-link': {
      en: ['Pressure + suspicious link', 'A deadline plus a link is the classic phishing recipe.'],
      vi: ['Hối thúc + link đáng ngờ', 'Hạn chót gấp kèm một đường link là công thức lừa đảo kinh điển.']
    },
    'combo-brand-badlink': {
      en: ['Company name + link that isn’t theirs', 'The message claims to be from a company, but the link goes somewhere else.'],
      vi: ['Tên công ty + link không phải của họ', 'Tin nhắn tự nhận là của một công ty nhưng link lại dẫn tới nơi khác.']
    },
    'combo-pay-link': {
      en: ['Payment through a link', 'Paying through a link in a message is how fake payment pages steal card details.'],
      vi: ['Thanh toán qua link', 'Trả tiền qua link trong tin nhắn là cách trang thanh toán giả đánh cắp thông tin thẻ.']
    },
    'combo-job-channel': {
      en: ['Easy job + private chat', 'High pay for simple tasks plus moving to WhatsApp/Telegram is the signature of task scams.'],
      vi: ['Việc nhẹ lương cao + chat riêng', 'Lương cao cho việc đơn giản kèm rủ sang Zalo/Telegram là dấu hiệu đặc trưng của lừa đảo nhiệm vụ.']
    },
    'combo-family-money': {
      en: ['New number + urgent need', 'Call the person on their old number before doing anything.'],
      vi: ['Số mới + cần tiền gấp', 'Hãy gọi vào số cũ của người thân trước khi làm bất cứ điều gì.']
    },
    'combo-code-link': {
      en: ['Code request + link', 'A link that asks for your one-time code is trying to log in to your account as you.'],
      vi: ['Đòi mã + link', 'Link đòi mã OTP là đang tìm cách đăng nhập vào tài khoản của bạn.']
    }
  };

  const COMBOS = [
    { id: 'combo-authority-money', w: 20, test: (h) => h.authority && (h.money || h['safe-account'] || h['unusual-payment']) },
    { id: 'combo-pressure-link', w: 10, test: (h, L) => (h.urgency || h.threat) && L.risky },
    { id: 'combo-brand-badlink', w: 10, test: (h, L) => (h.brand || h['account-problem'] || h.delivery || h.toll) && L.risky },
    { id: 'combo-pay-link', w: 10, test: (h, L) => h.money && L.any && !L.allOfficial },
    { id: 'combo-job-channel', w: 15, test: (h) => (h.job || h['easy-money']) && h['move-channel'] },
    { id: 'combo-family-money', w: 10, test: (h) => h['family-emergency'] && (h.money || h.urgency || h['move-channel']) },
    { id: 'combo-code-link', w: 10, test: (h, L) => h['ask-code'] && L.any && !L.allOfficial }
  ];

  const ADVICE = {
    always: {
      en: 'Don’t tap links or call numbers in the message. Open the official app, or type the company’s website yourself.',
      vi: 'Đừng bấm link hay gọi số trong tin nhắn. Hãy mở ứng dụng chính thức hoặc tự gõ địa chỉ website của đơn vị.'
    },
    codes: {
      en: 'Never share one-time codes, passwords or card details — with anyone, even “bank staff”.',
      vi: 'Tuyệt đối không đưa mã OTP, mật khẩu, thông tin thẻ cho bất kỳ ai, kể cả “nhân viên ngân hàng”.'
    },
    money: {
      en: 'Don’t send money or buy gift cards. Call the person or company back on a number you already trust.',
      vi: 'Đừng chuyển tiền hay mua thẻ cào. Gọi lại cho người/đơn vị đó qua số điện thoại bạn đã biết chắc.'
    },
    authority: {
      en: 'Real police and courts don’t handle cases by text or video call. Hang up and contact your local police station directly.',
      vi: 'Công an, tòa án không làm việc qua tin nhắn hay video call. Hãy ngắt liên lạc và đến trực tiếp cơ quan công an gần nhất.'
    },
    family: {
      en: 'Call your family member on their old number, or ask a question only they would know.',
      vi: 'Gọi vào số cũ của người thân, hoặc hỏi một câu chỉ người đó mới biết.'
    },
    app: {
      en: 'Don’t install apps or screen-sharing tools from a message. Only install apps from the official app store.',
      vi: 'Không cài ứng dụng hay phần mềm chia sẻ màn hình từ tin nhắn. Chỉ tải ứng dụng từ kho ứng dụng chính thức.'
    },
    job: {
      en: 'Jobs that pay you to like videos or “boost orders” end with you paying “deposits” you never get back.',
      vi: 'Việc được trả tiền để like video hay “chốt đơn” sẽ kết thúc bằng việc bạn phải nạp tiền và mất trắng.'
    },
    already: {
      en: 'Already paid or shared a code? Call your bank’s official hotline right away to freeze your account, then report it to the police.',
      vi: 'Lỡ chuyển tiền hoặc đưa mã? Gọi ngay tổng đài chính thức của ngân hàng để khóa tài khoản, rồi trình báo công an.'
    },
    report: {
      en: 'Report it: in the US and UK, forward scam texts to 7726 (free); in the US also at ReportFraud.ftc.gov. In Vietnam, text “S [sender’s number] [content]” to 156 or 5656, or report at canhbao.khonggianmang.vn.',
      vi: 'Tố cáo: ở Việt Nam, soạn “S [số gửi] [nội dung]” gửi 156 hoặc 5656, hoặc báo tại canhbao.khonggianmang.vn. Ở Mỹ và Anh, chuyển tiếp tin nhắn tới 7726.'
    },
    verify: {
      en: 'No common warning signs isn’t a guarantee. If a message asks for money, codes or personal details, check through an official channel first.',
      vi: 'Không thấy dấu hiệu quen thuộc không có nghĩa là chắc chắn an toàn. Nếu tin nhắn đòi tiền, mã hay thông tin cá nhân, hãy kiểm tra qua kênh chính thức trước.'
    }
  };

  /* ------------------------------------------------------------------ */
  /* 5. The analyzer                                                     */
  /* ------------------------------------------------------------------ */

  const VI_LETTERS_RE = /[ăâđêôơưàáạảãằắặẳẵầấậẩẫèéẹẻẽềếệểễìíịỉĩòóọỏõồốộổỗờớợởỡùúụủũừứựửữỳýỵỷỹ]/i;
  const VI_WORDS_RE = /\b(?:khong|cua|quy khach|tai khoan|ngan hang|vui long|chuyen|duoc|nguoi|thong bao|cong an|ban da|xin chao|cam on|chung toi|ma otp|hay|nhan)\b/g;

  function detectLanguage(original, norm) {
    if (VI_LETTERS_RE.test(original)) return { lang: 'vi', noDiacritics: false };
    const hits = (norm.match(VI_WORDS_RE) || []).length;
    if (hits >= 2) return { lang: 'vi', noDiacritics: true };
    return { lang: 'en', noDiacritics: false };
  }

  function levelFor(score, hasFlags) {
    if (!hasFlags) return 'none';
    if (score >= 60) return 'high';
    if (score >= 30) return 'medium';
    return 'low';
  }

  /**
   * Analyze a message. Returns score (0–100), level, flags with evidence,
   * inspected links, highlight spans and advice — all computed locally.
   */
  function analyze(input) {
    const original = String(input == null ? '' : input);
    if (!original.trim()) {
      return { score: 0, level: 'empty', flags: [], urls: [], highlights: [], advice: [], language: { lang: 'en', noDiacritics: false } };
    }
    const { text: norm, map } = normalize(original);
    const toOrig = (s, e) => ({ start: map[s], end: map[Math.max(s, e - 1)] + 1 });

    const hits = {};
    const flags = [];
    const addFlag = (id, cat, w, evidence) => {
      if (hits[id]) {
        hits[id].evidence.push(...evidence);
        return;
      }
      const f = { id, cat, weight: w, title: { en: TEXT[id].en[0], vi: TEXT[id].vi[0] }, explain: { en: TEXT[id].en[1], vi: TEXT[id].vi[1] }, evidence: evidence.slice() };
      hits[id] = f;
      flags.push(f);
    };

    // Links first, so link text isn't mistaken for words.
    const urlSpans = extractUrls(original);
    const urls = urlSpans.map((u) => Object.assign(inspectUrl(u.raw), { start: u.start, end: u.end }));
    const inLink = (s, e) => urlSpans.some((u) => s < u.end && e > u.start);

    // Text rules.
    for (const rule of RULES) {
      const evidence = [];
      for (const re of rule.re) {
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(norm))) {
          if (m[0].length === 0) { re.lastIndex++; continue; }
          if (rule.negatable && isNegated(norm, m.index)) continue;
          const span = toOrig(m.index, m.index + m[0].length);
          if (inLink(span.start, span.end)) continue;
          evidence.push({ start: span.start, end: span.end, text: original.slice(span.start, span.end) });
        }
      }
      if (evidence.length) addFlag(rule.id, rule.cat, rule.w, evidence);
    }

    // Invisible characters.
    const hidden = [];
    for (let i = 0; i < original.length; i++) if (HIDDEN_RE.test(original[i])) hidden.push({ start: i, end: i + 1, text: '' });
    if (hidden.length) addFlag('hidden-chars', 'tech', 15, hidden);

    // Words mixing Latin with Cyrillic/Greek letters (e.g. "Аpple").
    const mixed = [];
    const wordRe = /[\p{L}\p{M}]+/gu;
    let wm;
    while ((wm = wordRe.exec(original))) {
      const w = wm[0];
      if (/\p{Script=Latin}/u.test(w) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(w) && !inLink(wm.index, wm.index + w.length)) {
        mixed.push({ start: wm.index, end: wm.index + w.length, text: w });
      }
    }
    if (mixed.length) addFlag('mixed-script', 'tech', 20, mixed);

    // Link flags (each type counted once, evidence = every link that has it).
    for (const u of urls) {
      for (const lf of u.flags) {
        const def = LINK_FLAGS[lf.id];
        addFlag(lf.id, def.cat, def.w, [{ start: u.start, end: u.end, text: u.raw }]);
      }
    }

    // Combinations that are much stronger together.
    const L = {
      any: urls.length > 0,
      risky: urls.some((u) => u.risky),
      allOfficial: urls.length > 0 && urls.every((u) => (u.brand && u.brand.official) || u.gov)
    };
    for (const c of COMBOS) {
      if (c.test(hits, L)) addFlag(c.id, 'pattern', c.w, []);
    }

    const raw = flags.reduce((s, f) => s + f.weight, 0);
    const score = Math.max(0, Math.min(100, raw));
    const warningFlags = flags.filter((f) => f.weight > 0);
    const level = levelFor(score, warningFlags.length > 0);

    // Highest-weight first, good signs last.
    flags.sort((a, b) => b.weight - a.weight);

    // Highlight spans for the UI (merge overlaps; stronger category wins).
    const spans = [];
    for (const f of flags) {
      if (f.weight <= 0) continue;
      for (const ev of f.evidence) if (ev.end > ev.start && ev.text) spans.push({ start: ev.start, end: ev.end, cat: f.cat, id: f.id, w: f.weight });
    }
    spans.sort((a, b) => a.start - b.start || b.w - a.w);
    const highlights = [];
    for (const s of spans) {
      const last = highlights[highlights.length - 1];
      if (last && s.start < last.end) {
        if (s.end > last.end) last.end = s.end;
        if (s.w > last.w) { last.cat = s.cat; last.id = s.id; last.w = s.w; }
        if (!last.ids.includes(s.id)) last.ids.push(s.id);
      } else {
        highlights.push({ start: s.start, end: s.end, cat: s.cat, id: s.id, w: s.w, ids: [s.id] });
      }
    }

    // Advice tailored to what we found.
    const advice = [];
    const push = (k) => advice.push({ id: k, en: ADVICE[k].en, vi: ADVICE[k].vi });
    if (level === 'none' || level === 'low') {
      push('verify');
      if (L.any && !L.allOfficial) push('always');
    } else {
      push('always');
      if (hits['ask-code'] || hits['ask-card'] || hits['ask-login'] || hits['ask-identity']) push('codes');
      if (hits.money || hits['safe-account'] || hits['unusual-payment']) push('money');
      if (hits.authority) push('authority');
      if (hits['family-emergency']) push('family');
      if (hits['install-app']) push('app');
      if (hits.job || hits['easy-money']) push('job');
      push('already');
      push('report');
    }

    return {
      version: VERSION,
      score,
      level,
      flags,
      urls,
      highlights,
      advice,
      language: detectLanguage(original, norm),
      counts: { warnings: warningFlags.length, links: urls.length }
    };
  }

  return {
    VERSION, analyze, normalize, extractUrls, inspectUrl, splitHost, punycodeDecode, toUnicodeHost,
    deconfuse, levenshtein, defang, RULES, BRANDS, LINK_FLAGS, TEXT, ADVICE
  };
});
