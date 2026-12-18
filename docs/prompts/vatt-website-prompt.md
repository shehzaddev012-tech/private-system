# Prompt: build the Vatt product website (Next.js, static)

You are building the marketing and download website for **Vatt**, a remote desktop app made by the company **Reborn**. Vatt is Reborn's first product. Build a complete, production-quality site that looks distinctive (not like a template), loads fast, and is fully static.

## 1. Hard technical requirements

- **Framework:** Next.js (App Router, TypeScript), exported as a **fully static site**:
  - `next.config` must set `output: 'export'`, `images: { unoptimized: true }` and `trailingSlash: true`.
  - No API routes, server actions, middleware, ISR, `cookies()`/`headers()`, or anything that needs a Node server at runtime. `next build` must produce an `out/` folder that any static host can serve.
- **Styling:** Tailwind CSS. No heavy UI kits. Small, purposeful animations only (CSS or Framer Motion), and respect `prefers-reduced-motion`.
- **Project location:** everything lives in its own folder, `vatt-website/`, which is the root of its **own git repository**. It has its own `package.json`, `README.md`, `.gitignore` (ignore `node_modules`, `.next`, `out`), and lockfile. Do not depend on anything outside this folder.
- **Domain:** the site will be served at `https://vatt.{{REBORN_DOMAIN}}` (a subdomain of the company domain). Keep every domain, URL, price and email in **one config file**, `src/config/site.ts`, so the owner can change them without touching components.
- **Quality bar:**
  - Lighthouse 95+ on Performance, Accessibility, Best Practices and SEO, on mobile and desktop.
  - Semantic HTML, keyboard navigable, visible focus states, WCAG AA contrast.
  - Light and dark themes following the system setting.
  - Fully responsive from 360 px phones to 2560 px monitors.
- **SEO:** per-page `metadata` (title, description, Open Graph, Twitter card), a generated OG image per page (static PNGs created at build time are fine), `sitemap.xml`, `robots.txt`, favicon set, and a web manifest.
- **No tracking** scripts unless the config enables one. If you add analytics support, make it opt-in via config and privacy-friendly (for example Plausible).

## 2. What Vatt is (use only these facts)

Do not invent features, numbers, certifications, customers or testimonials. Everything below is true of the current app; anything not listed here must not be claimed.

- **Platform:** Windows 10 and 11, as a single small `.exe` (about 4 MB). No installer and no sign-up.
- **Connecting:**
  - Each computer gets a 9-digit **ID** and a 12-character **password** that Vatt generates. Users cannot pick weak passwords.
  - The other person types the ID and password and presses **Connect**.
- **Consent:**
  - By default the person at the shared computer must click **Yes** before anyone can see or control it.
  - Unattended access (no prompt) is an opt-in setting with a warning.
- **Always visible:**
  - While a session runs, a red bar on the shared computer shows who is connected and has a **Disconnect** button (or press Ctrl+Shift+F12 on the host's own keyboard).
  - Only the person at that computer can press it.
  - That person's own mouse and keyboard always take priority over the remote person's.
- **Security:**
  - End-to-end encrypted, using the Noise protocol framework.
  - The password is stretched with Argon2 into the key, so the relay server cannot read the session or guess the password.
  - Five wrong passwords in a row automatically replace the password.
- **Performance on slow internet:**
  - Mouse, keyboard and sound travel ahead of screen updates.
  - Vatt measures the link and keeps queues short, so clicks stay responsive even on about 1 Mbit/s.
  - Picture quality adapts automatically.
  - Parts of the screen that stop changing are resent sharply.
  - Full-screen mode shows the remote screen pixel for pixel when sizes match.
  - All monitors are shared.
- **Meeting mode** (unique selling point; give it its own section):
  - Hear the remote computer's sound, for example a Zoom, Teams or Meet call running there.
  - Speak into that meeting with your own microphone. This needs the free VB-Cable installed once on the remote computer, and includes echo cancellation and noise suppression.
  - Appear in that meeting with your own webcam as **"Vatt Camera"**. This needs Windows 11 and a one-time camera install on the remote computer.
- **Convenience:** a pointer that feels local, start with Windows, tray icon, and copy buttons for the ID and password.
- **Coming soon:** **macOS** and **Linux** versions. Show them as "Coming soon" with a "Notify me" action, never as available.
- **Honest notes** (put these on the download page):
  - The app is new and not yet code-signed, so Windows SmartScreen may warn. Explain "More info → Run anyway".
  - Show the SHA-256 checksum from config.

## 3. Pricing (show prices; no payments yet)

Payments are **not** taken on this site yet. Show the plans and prices, and make every plan button open a **"Join the waitlist / Get early access"** form instead of a checkout.

- Read plans from `src/config/pricing.ts`. Use the example below as placeholder content, and add a visible code comment `// TODO(owner): confirm plans and prices before launch`:
  - **Free**: personal use; all core features; community support.
  - **Pro**: example price `$9 / month`, billed yearly `$90 / year`; for professionals; meeting mode; priority support.
  - **Team**: example price `$19 / user / month`; central billing and team onboarding (label "coming soon" where the feature does not exist yet).
- Include a monthly/yearly toggle, a short pricing FAQ, and a note: "Payments open soon. Join the waitlist and we will email you first."
- **Waitlist form:**
  - Static-friendly. Post to a form service whose endpoint comes from config (for example Formspree or Getform). If no endpoint is configured, fall back to a `mailto:` link.
  - Fields: name, email, plan, and operating system (Windows / macOS / Linux).
  - Validate client-side, and show success and error states.

## 4. Pages and sections

1. **Home (`/`)**
   - Hero: a strong one-line promise about fast, private remote desktop that also works for meetings, with a primary "Download for Windows" button and a secondary "See pricing" button.
     - Below them, platform badges: Windows (available), macOS and Linux (coming soon).
   - A product visual: a stylised mock of the app window (your ID and password panel, plus the Connect panel) built in HTML/CSS or SVG. No stock photos.
   - "How it works" in 3 steps: open Vatt → share ID and password → they click Yes.
   - Feature grid: speed on slow internet, end-to-end encryption, consent and the visible session bar, sharp full-screen picture, multi-monitor, no install.
   - **Meeting mode** highlight section (sound, microphone, camera), with a simple diagram of the two computers.
   - Security summary linking to `/security`.
   - Pricing teaser linking to `/pricing`.
   - Final call to action plus the "made by Reborn" link to the company site.
2. **Download (`/download`)**
   - Download button (URL from config), file size, version and SHA-256 from config.
   - System requirements.
   - Step-by-step first run, including the SmartScreen note.
   - Setup steps for meeting mode (VB-Cable link `https://vb-audio.com/Cable/`, and the "Install Vatt Camera" button on Windows 11).
   - macOS and Linux "Notify me" form.
3. **Features (`/features`)**: deeper explanations of each feature above, with small diagrams.
4. **Meeting mode (`/meetings`)**: who it is for, how to set it up, and tips (headphones recommended, choose "CABLE Output" as the microphone and "Vatt Camera" as the camera in the meeting app).
5. **Security (`/security`)**:
   - Plain-language explanation of the ID/password model, end-to-end encryption, consent, the visible session bar, local priority, and the automatic password change.
   - Make clear what the relay server can and cannot see: it sees who connects to whom and when, never screen or sound content.
6. **Pricing (`/pricing`)**: as specified in section 3.
7. **Help (`/help`)**: getting started; troubleshooting ("ID not online", "wrong password", "Windows warning", "no sound into the meeting", "camera not listed"); contact.
8. **Legal:** `/privacy` and `/terms`, as clear placeholder text marked "Draft – to be reviewed", with the company name from config.
9. **404 page** that matches the design.

**Global:**
- Sticky header with logo, nav (Features, Meetings, Security, Pricing, Help) and a "Download" button.
- Footer with product links, "Vatt is a product of Reborn" (link to the company site), legal links, and the contact email from config.

## 5. Brand and design direction

- **Name:** "Vatt" (pronounced like "watt"). The idea is power and instant connection. Create a simple, original wordmark and icon (SVG). The icon should read well at 16 px.
- **Look:** confident, technical and clean.
  - Avoid generic purple-gradient SaaS clichés.
  - Pick a distinctive primary colour (for example an electric amber or signal green on near-black) and use it with discipline.
  - One display typeface plus one text typeface, self-hosted through `next/font`.
- **Motion:** subtle. For example the hero mock "connects" (password dots fill, then the remote screen fades in). No autoplay video.
- **Copy:** short, concrete sentences. No buzzwords. Every claim must be backed by section 2.

## 6. Deliverables

- The complete `vatt-website/` project. `npm install && npm run build` must succeed and produce `out/`.
- A `README.md` with:
  - local development steps
  - how to edit `site.ts` and `pricing.ts`
  - how to build
  - how to deploy the `out/` folder to a static host (Cloudflare Pages, Netlify, Vercel static, or an existing server behind Caddy/Nginx)
  - DNS for the subdomain: a CNAME or A record for `vatt.{{REBORN_DOMAIN}}`
  - a redirect so that `https://{{REBORN_DOMAIN}}/vatt` and `https://www.vatt.{{REBORN_DOMAIN}}` go to `https://vatt.{{REBORN_DOMAIN}}/`, both as host config examples and as a static `meta refresh` fallback page.
- Initialise git in `vatt-website/` and make one clean initial commit. Do **not** push; the owner will add the remote and push.
- **Before finishing:**
  - Run the build.
  - Fix all TypeScript and lint errors.
  - Check every page at 360 px and 1440 px widths.
  - Confirm that no text claims anything not listed in section 2.

## 7. Values for `site.ts` (placeholders the owner fills)

```ts
export const site = {
  company: "Reborn",
  companyUrl: "https://{{REBORN_DOMAIN}}",
  productUrl: "https://vatt.{{REBORN_DOMAIN}}",
  downloadUrl: "https://helm.trademint.online/download/vatt.exe", // current build
  downloadVersion: "0.1.0",
  downloadSizeMB: 4,
  downloadSha256: "TODO",
  contactEmail: "hello@{{REBORN_DOMAIN}}",
  waitlistEndpoint: "", // e.g. https://formspree.io/f/xxxx ; empty = mailto fallback
};
```
