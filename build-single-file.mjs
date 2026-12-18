// Builds dist/before-you-tap.html: the whole app in one file (handy for sharing, hosting anywhere or offline use).
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';

const read = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
const icon = 'data:image/svg+xml;base64,' + Buffer.from(read('icon.svg')).toString('base64');
const inlineScript = (code) => '<script>\n' + code.replace(/<\/script/gi, '<\\/script') + '\n</script>';

// Description used when the single file is hosted as a Claude artifact.
const searchMeta = '<meta name="claude:search" content="Before You Tap is a scam message checker: paste a suspicious text, email or chat message and it highlights the red flags, inspects every link and explains each warning in English or Vietnamese. It also has a practice game for spotting scams. Clean cards under a navy header with colour-coded highlights, like a phishing or spam detector.">';

// Restores the text box if the hosted page is reloaded by a new version (no-op elsewhere).
const hot = `<script type="module">const h=self.claude?.hot,$=i=>document.getElementById(i),v=e=>/checkbox|radio/.test(e.type)?e.checked:e.value,was={},t={},L=new Promise(r=>addEventListener('DOMContentLoaded',r)).then(()=>document.querySelectorAll('input,textarea,select').forEach(e=>{if(/^[cr]|-o/.test(e.type)||!/[^a-z](file|select-m.*|pass(wd|words?|code|phrase|port)?|pwd|[a-z]*(secret|token)|(api|private)[\\W_]*keys?|cc(n.*)?|(credit|debit)?card(n.*)?|cv[vc]|security[\\W_]*(code|num.*)|ssn|iban|pin(code)?|t?otp|(account|routing)[\\W_]*n(um(ber)?|o)|one-time)[^a-z]/i.test(['',e.type,e.id,e.name,e.autocomplete,e.ariaLabel,e.placeholder,e.labels?.[0]?.textContent,''].join().replace(/[A-Z]+/g,c=>' '+c)))was[e.id]=v(e)}));let n=0;for(const x of['keydown','pointerdown'])addEventListener(x,e=>e.isTrusted&&(n=0),true);addEventListener('input',e=>{t[e.target.id]=1;h?.snapshot(()=>({_:Object.keys(t).filter(i=>i in was&&$(i)).map(i=>[i,was[i],v($(i))]),n:n+1}))},true);h?.ready(async d=>{await L;if((n=d.n|0)<9)d._?.forEach(([i,a,b])=>{const e=$(i),c=e&&v(e);if(e&&was[i]===a&&c!==b)if(b===!!b)e.click();else if(e.value=b,e.value!==b)e.value=c;else for(const x of['input','change'])e.dispatchEvent(new Event(x,{bubbles:true}))})})</script>`;

let html = read('index.html')
  .replace(/(<\/title>)/, `$1\n  ${searchMeta}`)
  .replace(/\s*<link rel="manifest"[^>]*>/, '')
  .replace(/\s*<link rel="apple-touch-icon"[^>]*>/, '')
  .replace(/<link rel="icon"[^>]*>/, `<link rel="icon" href="${icon}" type="image/svg+xml">`)
  .replace(/<link rel="stylesheet" href="styles.css">/, () => '<style>\n' + read('styles.css') + '\n</style>')
  .replace(/<script src="analyzer.js"><\/script>/, () => '<script>window.BYT_SINGLE_FILE = true;</script>\n  ' + inlineScript(read('analyzer.js')))
  .replace(/<script src="samples.js"><\/script>/, () => inlineScript(read('samples.js')))
  .replace(/<script src="app.js"><\/script>/, () => inlineScript(read('app.js')))
  .replace(/<\/body>/, () => hot + '\n</body>');

mkdirSync(new URL('dist/', import.meta.url), { recursive: true });
writeFileSync(new URL('dist/before-you-tap.html', import.meta.url), html);
console.log('Wrote dist/before-you-tap.html (' + Math.round(html.length / 1024) + ' KB)');
