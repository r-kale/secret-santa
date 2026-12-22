# Secret Santa — Zero-Server Private Gift Exchange

A privacy-first, zero-backend Secret Santa generator designed for **GitHub Pages**. Everything runs strictly inside the browser with zero servers, zero trackers, zero cookies, and zero external network requests.

## Privacy & Security Architecture

- **URL Fragment Transport (`#s1-…`)**: Each participant's assignment is stored exclusively in the URL fragment (`#...`). Per RFC 3986, browsers never send URL fragments in HTTP requests, so GitHub Pages, CDNs, and proxies never see participant names, wishlists, or pairings.
- **Authenticated Encryption (`AES-256-GCM`)**: Each link is encrypted with a fresh 256-bit random key and 96-bit IV via the browser's native Web Crypto API (`crypto.subtle`), producing opaque, tamper-evident ciphertext.
- **Blind Organizer Mode**: Plaintext pairings are immediately discarded from memory right after link encryption. The organizer only sees sealed URLs per participant and can safely participate in the exchange too.
- **Strict Content Security Policy (`connect-src 'none'`)**: The browser itself blocks `fetch`, `XMLHttpRequest`, `WebSocket`, and beacons from transmitting data anywhere. No third-party fonts, CDNs, or analytics scripts are loaded.
- **Zero Persistence**: No cookies, no `localStorage`, no `sessionStorage`, and `referrer-policy: no-referrer`.
- **Built-in Live Privacy Audit**: Open the **Privacy Audit** drawer anytime to inspect live loaded resource origins, CSP enforcement, storage counters, and Web Crypto status.

### Honest Threat Model

- **What this protects against**: Server-side logging, third-party trackers, accidental organizer spoilers, link-preview scrapers reading plaintext names, and tampered/truncated URLs (detected by GCM authentication).
- **What to keep in mind**: Each reveal link is self-contained (bearer secret). Anyone who receives the complete URL can open that specific assignment, so send each link privately over a trusted channel (e.g., Signal, WhatsApp, iMessage, or direct message). Participants should bookmark their link since no server keeps a backup.

## Features

- **Event Details**: Optional exchange title, budget, date, and notes embedded inside each sealed link.
- **Participant Hints / Wishlists**: Optional gift preferences shown only to the person who draws that participant, plus bulk list paste (`Name - hint`).
- **Exclusion Rules**: Mutual exclusions (`↮`, e.g., couples/households) and one-way exclusions (`↛`, e.g., last year's match) with real-time mathematical feasibility validation (Kuhn bipartite matching) and CSPRNG matching (`crypto.getRandomValues` with rejection sampling).
- **Ultra-Minimal Swiss UI**: Fast, accessible, responsive vanilla HTML/CSS/JS with zero dependencies.

## Deploy to GitHub Pages

1. Create a new GitHub repository and push this folder to the `main` branch:
   ```bash
   git init -b main
   git add .
   git commit -m "Initial privacy-focused Secret Santa page"
   git remote add origin https://github.com/<your-username>/<your-repo>.git
   git push -u origin main
   ```
2. In your GitHub repository, open **Settings → Pages**.
3. Under **Build and deployment → Source**, choose **GitHub Actions**.
4. Push to `main` (or trigger the workflow manually in the **Actions** tab). Your site will publish at `https://<your-username>.github.io/<your-repo>/`.

## Local Development & Tests

Run the automated test suite (Node.js 20+):

```bash
node --test tests/test.mjs
```

Serve locally over HTTP (required for ES modules & Web Crypto):

```bash
python3 -m http.server 8000
```

Then open `http://localhost:8000`.
