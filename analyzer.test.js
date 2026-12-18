// Run with: npm test   (uses Node's built-in test runner, no dependencies)
const test = require('node:test');
const assert = require('node:assert/strict');
const A = require('./analyzer.js');
const S = require('./samples.js');

const ids = (r) => r.flags.map((f) => f.id);
const has = (text, id) => ids(A.analyze(text)).includes(id);

test('every scam sample is rated high risk, every real one is low', () => {
  for (const s of S.SAMPLES) {
    const r = A.analyze(s.text);
    if (s.scam) assert.equal(r.level, 'high', `${s.id} should be high, got ${r.level} (${r.score})`);
    else assert.ok(r.score < 30, `${s.id} should be low, got ${r.score}: ${ids(r)}`);
  }
});

test('asking for a code is flagged, warning not to share one is not', () => {
  assert.ok(has('Please send me the 6-digit code I just sent to your phone', 'ask-code'));
  assert.ok(has('Kindly forward the verification code to our agent', 'ask-code'));
  assert.ok(has('I sent you a code by mistake, can you send it back?', 'ask-code'));
  assert.ok(!has('Your code is 4471. Never share this code with anyone.', 'ask-code'));
  assert.ok(!has('Do not share your OTP or password with anyone.', 'ask-code'));
  assert.ok(!has('Share your code with friends and get 10% off!', 'ask-code'));
});

test('Vietnamese works with and without diacritics', () => {
  assert.ok(has('Vui lòng cung cấp mã OTP để hoàn tất xác minh', 'ask-code'));
  assert.ok(has('vui long cung cap ma otp de hoan tat xac minh', 'ask-code'));
  assert.ok(!has('Tuyệt đối không cung cấp mã OTP cho bất kỳ ai', 'ask-code'));
  assert.ok(has('Yêu cầu chuyển tiền vào tài khoản an toàn', 'safe-account'));
  assert.ok(has('yeu cau chuyen tien vao tai khoan an toan', 'safe-account'));
  const lang = A.analyze('Quy khach vui long thanh toan khoan no').language;
  assert.equal(lang.lang, 'vi');
  assert.equal(lang.noDiacritics, true);
});

test('everyday messages stay quiet', () => {
  for (const t of [
    'Hey, are we still on for lunch tomorrow at 12?',
    'Your package will be delivered today between 2 and 4pm.',
    'Hẹn gặp lại bạn nhé!',
    'Tôi gửi tiền cho má rồi nha',
    'Meeting moved to Tp.HCM office, budget 2.000.000 VND, see notes in report.zip e.g. page 3'
  ]) {
    const r = A.analyze(t);
    assert.ok(r.score < 30, `"${t}" scored ${r.score}: ${ids(r)}`);
    assert.equal(r.urls.length, 0, `"${t}" should contain no links, found ${r.urls.map((u) => u.raw)}`);
  }
});

test('links: brand pretenders, look-alikes and tricks', () => {
  const flagsOf = (url) => A.inspectUrl(url).flags.map((f) => f.id);
  assert.ok(flagsOf('https://paypal.com-login-secure.xyz/a').includes('link-brand-mismatch'));
  assert.ok(flagsOf('paypa1.com').includes('link-lookalike'));
  assert.ok(flagsOf('vietcornbank.com.vn').includes('link-lookalike'));
  assert.ok(flagsOf('https://www.paypal.com@login-check.top/x').includes('link-userinfo'));
  assert.equal(A.inspectUrl('https://www.paypal.com@login-check.top/x').registrable, 'login-check.top');
  assert.ok(flagsOf('http://203.0.113.7/login').includes('link-ip'));
  assert.ok(flagsOf('bit.ly/3xYz9').includes('link-shortener'));
  assert.ok(flagsOf('secure.login.bidv.com.vn.verify-user.cc').includes('link-brand-mismatch'));
  assert.ok(flagsOf('secure.login.bidv.com.vn.verify-user.cc').includes('link-many-subdomains'));
  assert.ok(flagsOf('dichvucong-gov.vn/login').includes('link-fake-gov'));
  assert.ok(flagsOf('https://dichvucong.gov.vn').includes('link-gov-official'));
  assert.ok(flagsOf('https://vcbdigibank.vietcombank.com.vn/').includes('link-official'));
  assert.ok(flagsOf('https://my-bank-login.web.app').includes('link-free-host'));
  assert.deepEqual(flagsOf('https://www.amazon.co.uk/orders'), ['link-official']);
});

test('punycode look-alike domains are decoded and caught', () => {
  const u = A.inspectUrl('https://аpple-id-support.com');
  assert.ok(u.host.startsWith('xn--'));
  assert.equal(u.unicodeHost, 'аpple-id-support.com');
  assert.ok(u.flags.some((f) => f.id === 'link-punycode'));
  assert.ok(u.flags.some((f) => f.id === 'link-lookalike'));
  assert.equal(u.brand.name, 'Apple');
});

test('registrable domain handles multi-part suffixes', () => {
  assert.equal(A.splitHost('a.b.example.com.vn').registrable, 'example.com.vn');
  assert.equal(A.splitHost('paypal.com.evil.top').registrable, 'evil.top');
  assert.equal(A.splitHost('my-bank.github.io').registrable, 'my-bank.github.io');
});

test('link extraction trims punctuation and finds bare domains', () => {
  const urls = A.extractUrls('Go to example.top. Or (see https://site.xyz/a?b=1), then www.foo.vn!');
  assert.deepEqual(urls.map((u) => u.raw), ['example.top', 'https://site.xyz/a?b=1', 'www.foo.vn']);
});

test('invisible characters and mixed alphabets are flagged', () => {
  assert.ok(has('Pay\u200Bpal: please verify your account', 'hidden-chars'));
  assert.ok(has('Your Аpple account is locked', 'mixed-script'));
  assert.ok(!has('Your Apple account update', 'mixed-script'));
});

test('highlights point at the original text, accents included', () => {
  const text = 'Vui lòng cung cấp mã OTP ngay lập tức';
  const r = A.analyze(text);
  const spans = r.highlights.map((h) => text.slice(h.start, h.end));
  assert.ok(spans.some((s) => s.includes('cung cấp mã OTP')), spans.join(' | '));
  assert.ok(spans.some((s) => s.includes('ngay lập tức')), spans.join(' | '));
});

test('defang makes links unclickable', () => {
  assert.equal(A.defang('https://evil.top/x'), 'hxxps://evil[.]top/x');
});

test('scores are capped between 0 and 100', () => {
  const all = S.SAMPLES.map((s) => s.text).join('\n');
  const r = A.analyze(all);
  assert.ok(r.score <= 100 && r.score >= 0);
  assert.equal(A.analyze('').level, 'empty');
});
