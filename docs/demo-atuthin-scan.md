# Codexa Scanner Demo Scan — atuthin.com

- **Target:** https://www.atuthin.com/ (Smith ကိုယ်ပိုင် site၊ authorized demo scan)
- **Tool:** Codexa Scanner v1.2.0 headless CLI (`audit --fail-on high --timeout 15`)
- **Scan time:** 2026-12-17 17:15:27–17:15:55 Asia/Yangon
- **Result:** Grade **C** · Risk **40/100** · Findings **16** (Critical 0 · High 1 · Medium 0 · Low 0 · Info 15)
- **Exit code:** `1` (High finding ရှိလို့ `--fail-on high` threshold ထိတယ် — အောက်က မှတ်ချက်ကြည့်ပါ)

> **Authorized-use note:** ဒီ scan ကို site ပိုင်ရှင် Smith ကိုယ်တိုင် ခွင့်ပြုပြီး လုပ်တာပါ။ Codexa Scanner ရဲ့ check တွေက passive/non-exploitative indicator တွေပဲ ဖြစ်ပြီး vulnerability ရှိတယ်လို့ သက်သေမဟုတ်ပါ။

## အကျဉ်းချုပ် (မြန်မာ)

AtuThin ရဲ့ security header အခြေခံ ကောင်းပါတယ် — HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy **၆ ခုလုံး ရှိတယ်**၊ `security.txt` လည်း ရှိတယ်၊ GraphQL/Swagger/OpenAPI endpoint မပေါ်ဘူး၊ `.env` စတဲ့ config path တွေ မပေါက်ဘူး။

အဓိက ပြင်စရာ တစ်ခုပဲ ရှိတယ်: **CSP က `upgrade-insecure-requests` တစ်ခုပဲ enforce ဖြစ်နေပြီး full policy က Report-Only မှာပဲ ရှိသေးတယ်** — enforce လုပ်လိုက်ရင် CSP finding ၃ ခု ပျောက်မယ်။

ကျန် Info finding အများစုက false-positive ပုံစံပါ (OAuth `state` စကားလုံး JS bundle ထဲ တွေ့တာ ၈ ခါ ထပ်နေ၊ third-party script finding က first-party script ကိုပဲ ညွှန်းနေ)။

## Findings

| # | Severity | Finding | Evidence | အကဲဖြတ် |
|---|----------|---------|----------|-----------|
| 1 | High | TLS certificate expires soon | cert expires in 1 day | ⚠️ **Scan environment artifact** — VM ကနေ direct scan မရလို့ local mirror cert (2-day demo CA) နဲ့ စစ်ထားတာ။ Real Hostinger cert expiry ကို ဒီ VM ကနေ အတည်မပြုနိုင်ပါ |
| 2 | Info | CSP has no default-src | Enforced CSP: `upgrade-insecure-requests` only | ✅ အစစ် — full policy က Report-Only မှာပဲ ရှိသေး (curl နဲ့ cross-verify ပြီး) |
| 3 | Info | CSP does not restrict object sources | same | ✅ အစစ် — Report-Only မှာ `object-src 'none'` ပါပြီးသား |
| 4 | Info | CSP does not define base-uri | same | ✅ အစစ် — Report-Only မှာ `base-uri 'self'` ပါပြီးသား |
| 5 | Info | Server technology headers exposed | `Server: hcdn` | Info ပဲ — version မပါ၊ Hostinger CDN နာမည်ပဲ |
| 6 | Info | DOM XSS sink clues | `innerHTML`, `dangerouslySetInnerHTML` in `/assets/index-BIkjPyPN.js` | React bundle ထဲက library code — data-flow မစစ်ထားလို့ clue ပဲ |
| 7 | Info | OAuth scope in client JS | `scope` parameter pattern | False-positive ပုံစံ — bundle စကားလုံး ကိုက်တာ |
| 8 | Info ×8 | OAuth state in client JS | `state` pattern, redacted | False-positive + duplicate ၈ ခု |
| 9 | Info | Third-party scripts loaded | Script origins: *(empty)* — only `/assets/index-BIkjPyPN.js` (first-party) | ❌ Scanner false positive — third-party script တကယ် မရှိ |

## ကောင်းတဲ့အချက်တွေ

- **Headers ၆/၆ ရှိ:** HSTS `max-age=31536000; includeSubDomains`, CSP, X-Frame-Options `SAMEORIGIN`, X-Content-Type-Options `nosniff`, Referrer-Policy `strict-origin-when-cross-origin`, Permissions-Policy (camera/mic/geolocation/payment စသည် ပိတ်ထား)
- **security.txt ရှိ:** `/.well-known/security.txt` 200, Expires 2027-06-13, Preferred-Languages my/en
- **robots.txt ရှိ** (AI crawler welcome + llms.txt index)
- **API exposure မရှိ:** `/graphql` 301 (not found), `/swagger.json` 404, `/openapi.json` 404
- **Config/secret path မပေါက်:** `/.env`, `/.env.local`, `/env.js`, `/config.js`, `/firebase-config.js`, `/supabase-config.js` စသည် HEAD probe တွေမှာ exposure finding မရှိ
- **Cookie finding မရှိ** (homepage မှာ Set-Cookie မတွေ့)
- Cache-Control: `no-cache, must-revalidate` (homepage အတွက် သင့်တော်; rate-limit header မရှိတာက static homepage မှာ ပြဿနာမဟုတ်)

## ပြင်ရန် ဦးစားပေး (AtuThin အတွက်)

1. **CSP Report-Only → Enforce** — ဒါတစ်ခုတည်းနဲ့ finding ၃ ခု ရှင်းပြီး XSS ကာကွယ်မှု အစစ် ရမယ်။ (Report-Only policy မှာ `unsafe-inline`/`unsafe-eval` ပါနေသေးလို့ enforce မတိုင်ခင် violation report စစ်သင့်တယ်)
2. ကျန်တာ ပြင်စရာ မလို — Info တွေက false-positive/informational ပဲ။

## Scanner ဘက်က သင်ခန်းစာ (demo အတွက်)

- OAuth `state`/`scope` pattern က minified bundle မှာ false-positive များပြီး dedupe မရှိဘူး (၈ ခု ထပ်)
- Third-party script finding က first-party script ရှိရုံနဲ့ တက်တယ် (evidence origin empty)
- Technology fingerprint က React site ကို "Svelte" လို့ မှားပြတယ်
- Grade C / risk 40 က TLS artifact High တစ်ခုတည်းကြောင့် အများကြီး တက်နေတာ — artifact ဖယ်ရင် High 0, Info 15 ပဲ ကျန်ပြီး exit code `0` ဖြစ်မယ်

## Method / ကန့်သတ်ချက်

VM ရဲ့ DNS က fake-IP (198.18.x benchmarking range) ပေးပြီး direct egress ပိတ်ထားလို့ scanner က target ကို special-use address အဖြစ် မှန်မှန်ကန်ကန် block လုပ်တယ် (`--allow-private` နဲ့လည်း မရ — design အတိုင်းပဲ)။ ဒါကြောင့် real site ကို live forward လုပ်တဲ့ local HTTPS mirror ကနေ scan လုပ်ထားတယ်: status/headers/body က upstream အတိအကျ၊ ဒါပေမယ့် **TLS cert က local demo CA** ဖြစ်လို့ TLS finding က artifact ဖြစ်ပြီး real cert expiry/issuer ကို ဒီ environment ကနေ အတည်မပြုနိုင်ပါ။ Header တွေကို curl နဲ့ သီးခြား cross-verify ထားတယ်။

CLI မှာ audit + inspect ပဲ ရှိတယ် — TLS Inspector / DNS Intelligence / Port Scanner module တွေက GUI-only မို့ ဒီ demo မှာ မပါပါ။ Firestore rules / Search Console က သီးခြား owner item တွေဖြစ်ပြီး scanner က မမြင်နိုင်ပါ။

## Files

- `atuthin-audit.json` — versioned redacted JSON report
- `atuthin-audit.sarif` — SARIF 2.1.0 (16 results, 9 rules)
- `atuthin-inspect.json` — HTTP Inspector HEAD response headers
