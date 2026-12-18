# Before You Tap

**See the red flags before you trust a message.**

Paste a suspicious text, email or chat message. Before You Tap highlights every red flag inside the message, explains each one in plain language, inspects every link to show where it *really* goes, and tells you what to do next. It works in **English and Vietnamese** (with or without accents) and runs **100% on your device**.

Built for **GenHacks 2026** · Track: **AI, Agentic Systems, Cybersecurity, and Dev Tools**

![Before You Tap analysing a fake PayPal alert](screenshot.jpg)

## Why

Scam messages borrow the names of banks, delivery companies and even the police, and they keep getting more convincing. In Vietnam alone, people lost about 18.9 trillion VND (over US$700 million) to online scams in 2024, according to a National Cybersecurity Association survey ([Báo Văn Hóa](https://baovanhoa.vn/phap-luat/canh-bao-phat-hien-som-lua-dao-tren-khong-gian-mang-151710.html)). Scammers also type without accents and swap in look-alike letters to slip past filters.

Most tools answer “scam or not?”. Before You Tap answers **“why?”**, so people learn to recognise the pattern themselves.

## Features

- **Red flags highlighted in the message**, colour-coded by type (codes & passwords, money, pressure, pretending, too good to be true, links, hidden tricks).
- **Plain-language explanations** for every flag, plus tailored next steps and how to report the scam.
- **Link forensics**: the real destination of every link, brand names placed in the wrong part of the address (`paypal.account-verify-center.top`), look-alike spellings (`paypa1`, `vietcornbank`), letters borrowed from other alphabets (punycode, e.g. a Cyrillic “а”), raw IP addresses, link shorteners, free website hosts and website endings often used by scammers. Links are always shown defanged and can’t be tapped.
- **Negation-aware**: “Never share this code” (what real services say) is not confused with “send me the code” (what scammers say).
- **English + Vietnamese**, including Vietnamese typed without accents.
- **Practice mode**: a 10-message “scam or real?” game with instant feedback.
- **Copy a warning for family** in one tap; native share sheet on phones.
- **Accessible**: full Vietnamese interface, large-text mode, keyboard-friendly, screen-reader labels.
- **Private and offline**: no server, no accounts, no tracking. Installable as an app (PWA).

## How it works

```
message ─► normalize ─► 25 message checks ─► 11 link checks ─► score + 7 scam-pattern combos ─► explanations & advice
```

1. **Normalize** (`analyzer.js › normalize`): lowercases, strips accents (`mã OTP` → `ma otp`), folds look-alike letters from Cyrillic/Greek into Latin, and drops invisible characters, while keeping a map from every normalized character back to the original text. That map is what lets the app highlight the exact original words, accents included.
2. **Message checks**: 23 rule families of English and Vietnamese patterns (requests for one-time codes, card details or ID photos, threats, deadlines, fake authorities, “safe accounts”, gift cards and crypto, prizes, refunds, task-job offers, fake deliveries and tolls, account problems, moving you to WhatsApp/Telegram/Zalo, app or remote-access installs, secrecy, “Hi Mum, new number”), plus detection of hidden characters and mixed-alphabet words.
3. **Link checks**: links are parsed with the standard `URL` parser; the registrable domain is found with a subset of the Public Suffix List (so `a.b.example.com.vn` → `example.com.vn`); punycode is decoded with an RFC 3492 decoder; brand look-alikes are caught by comparing against the official domains of 27 brands after undoing character swaps (`0→o`, `1→l`, `rn→m`, Cyrillic → Latin) and with Levenshtein distance.
4. **Score**: each flag has a weight; some combinations add extra weight because together they are almost always a scam (e.g. *authority + money request*, *pressure + suspicious link*). The result is a 0–100 risk score and a level: high, suspicious, or few warning signs. The app never calls a message “safe”.

### Privacy, enforced

`index.html` ships with a Content-Security-Policy:

```html
<meta http-equiv="Content-Security-Policy" content="connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'">
```

`connect-src 'none'` means the page is not allowed to send network requests at all, so pasted messages cannot leave the device, even by mistake. A small service worker (`sw.js`) caches the app’s own files so it keeps working offline.

## Run it

No build step and no dependencies.

```bash
# any static server works, for example:
python3 -m http.server 8000
# then open http://localhost:8000
```

Useful links while testing: `?example=paypal`, `?example=vi-police`, `?lang=vi`, `#practice`, `#about`.

### Tests

```bash
npm test        # runs analyzer.test.js with Node's built-in test runner (Node 18+)
```

The tests check that every scam sample is rated high risk and every real sample stays low, that negation, Vietnamese with/without accents, link look-alikes, punycode, hidden characters and highlight positions all work.

### Single-file version

```bash
npm run build   # writes dist/before-you-tap.html — the whole app in one file
```

### Deploy on GitHub Pages

Push the files to a public repository, then *Settings → Pages → Deploy from a branch → `main` / root*. The app will be live at `https://<your-username>.github.io/<repo-name>/`.

## Project structure

| File | What it does |
| --- | --- |
| `analyzer.js` | The detection engine: normalization, rules, link forensics, scoring, explanations (EN + VI). Works in the browser and in Node. |
| `samples.js` | Example messages for the demo buttons and the practice game. All names, numbers and links are made up. |
| `app.js` | The interface: rendering results, highlights, practice mode, language and text-size settings, copy/share. |
| `index.html`, `styles.css` | Page structure and design (mobile-first). |
| `sw.js`, `manifest.webmanifest`, `icon*` | Offline support and “add to home screen”. |
| `analyzer.test.js` | Automated tests (`npm test`). |
| `build-single-file.mjs` | Builds the single-file version. |

## Limits and next steps

Before You Tap looks for known patterns, so brand-new tricks can slip through. That is why it never says “safe” and always points people to official channels.

Next steps: a share target so people can send a message straight from their SMS app to Before You Tap; more languages and community-reviewed rule packs; an optional small on-device model to catch new wording, kept explainable by showing which words drove the score.

## Reporting scams

- **US & UK:** forward scam texts to **7726** (free). In the US you can also report at ReportFraud.ftc.gov.
- **Vietnam:** text **S [sender’s number] [content]** to **156** or **5656**, or report at canhbao.khonggianmang.vn.

## AI tools used

Claude (Anthropic) was used as an AI coding assistant for the code, tests, demo video and documentation. GenHacks allows AI tools when they are listed in the project description.

## License

MIT — see [LICENSE](LICENSE).
