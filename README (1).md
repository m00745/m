# SafeURL

A minimal, premium web app that analyzes whether a website looks safe to visit and returns an easy-to-read safety report. Dark theme, Inter typography, an animated trust-score ring, and expandable security indicators — built to feel like a real SaaS product, not a school project.

> **Note:** SafeURL currently runs on **demo logic**. The scores and indicators are illustrative, not a real security verdict. The code is structured so each check can be swapped for a live API without touching the UI (see [Wiring real APIs](#wiring-real-apis)).

---

## Features

- **Trust score (0–100)** shown in an animated ring that fills and counts up, colored by risk band (green / yellow / red).
- **Five security indicators**, each expandable on tap to reveal plain-language guidance:
  - HTTPS enabled
  - Valid SSL certificate
  - No suspicious keywords (phishing heuristic)
  - Domain age
  - Reputation / blacklist
- **At-a-glance summary** — a status pill (Safe / Caution / High risk) plus a pass/warn/fail count.
- **One tap examples** — preset chips demonstrate a safe, a suspicious, and a neutral result.
- **Polished UX** — input validation, auto-prepended `https://`, friendly errors, Enter-to-analyze, loading spinner, "Analyze another" reset.
- **Responsive** on desktop and mobile, with `prefers-reduced-motion` support.
- **Ambient aurora background** with a subtle film-grain texture.

---

## Files

| File | Purpose |
| --- | --- |
| `index.html` | Markup. Links the stylesheet and script. |
| `style.css` | All styling, design tokens, animations. |
| `script.js` | Analysis logic, rendering, interactions. |
| `safeurl.html` | **Single-file build** — `index.html` with the CSS and JS inlined. Use this for quick preview or sharing. |

The split files and the single file are equivalent; the single file is just self-contained.

---

## Running it

No build step, no dependencies.

- **Quickest:** open `safeurl.html` in any modern browser.
- **Modular version:** keep `index.html`, `style.css`, and `script.js` **in the same folder** and open `index.html`. (If the three are separated, the page can't find its CSS/JS.)

The only external resource is the Inter font from Google Fonts; everything else, including the grain texture, is inline.

---

## How analysis works

Each check is its own function in `script.js` and returns a normalized object, so the UI never cares where the data came from:

```js
{
  status,      // "pass" | "warn" | "fail"
  title,       // short headline
  description, // one-line summary (always visible)
  detail,      // plain-language guidance (revealed on tap)
  weight       // contribution to the trust score
}
```

`calculateTrustScore()` folds the checks into a 0–100 number (a `pass` earns full weight, a `warn` half, a `fail` none). `analyzeUrl()` runs all five checks and is the single place to replace with one backend call.

### Demo behavior

- **Trusted domains** (`google.com`, `github.com`, `apple.com`, `microsoft.com`) return high scores.
- **Risky keywords** in the URL (`login`, `verify`, `gift`, `free`, `crypto`, `wallet`, `bonus`, and a few more) lower the score and trip the phishing/blacklist checks.
- **Everything else** gets realistic, varied results seeded by a hash of the hostname — so re-analyzing the same URL returns the **same** report rather than reshuffling.

---

## Wiring real APIs

The architecture is intentionally API-ready. Each placeholder function carries a `// TODO (real API)` comment marking exactly where a request goes:

| Function | Replace its body with a call to… |
| --- | --- |
| `checkHTTPS()` | the resolved scheme / redirect chain |
| `checkSSL()` | a certificate inspector (e.g. SSL Labs) |
| `checkDomainAge()` | WHOIS / RDAP creation date |
| `checkBlacklist()` | reputation feeds (Safe Browsing, PhishTank, abuse lists) |
| `checkPhishing()` | a phishing heuristic / ML endpoint |
| `calculateTrustScore()` | an authoritative backend score, if available |

The simulated network delay lives in `handleAnalyze()` as a `setTimeout`. Swap it for a real request:

```js
// Replace the setTimeout(...) with:
const report = await fetch("/api/analyze", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ url: url.href }),
}).then((r) => r.json());

renderResult(url.href, report);
```

As long as `report` keeps the `{ score, checks }` shape, the entire UI keeps working unchanged.

---

## Design tokens

Defined as CSS custom properties at the top of `style.css`:

| Token | Value |
| --- | --- |
| Background | `#09090B` |
| Card | `#111113` |
| Border | `rgba(255,255,255,0.08)` |
| Primary text | `#FFFFFF` |
| Secondary text | `#A1A1AA` |
| Safe (accent) | `#4ADE80` |
| Warning | `#FBBF24` |
| Danger | `#EF4444` |

A single `--accent` variable is recolored per result, so only one accent is ever on screen at a time.

---

## Tech

Plain HTML, CSS, and vanilla JavaScript. No frameworks, no bundler, no runtime dependencies.

---

## License

Use it freely for your own projects.
