# Prompt: build the Reborn company website (Next.js, static)

You are building the company website for **Reborn**, a young software company. Its **first product is Vatt**, a fast, private remote desktop app (it has its own site at `https://vatt.{{REBORN_DOMAIN}}`). The company site must present Reborn credibly, make Vatt the hero product, and leave room for future products. It must look distinctive, load fast, and be fully static.

## 1. Hard technical requirements

- **Framework:** Next.js (App Router, TypeScript), exported as a **fully static site**:
  - `next.config` must set `output: 'export'`, `images: { unoptimized: true }` and `trailingSlash: true`.
  - No API routes, server actions, middleware, ISR, or anything that needs a Node server at runtime. `next build` must produce an `out/` folder that any static host can serve.
- **Styling:** Tailwind CSS, with small, purposeful motion that respects `prefers-reduced-motion`.
- **Project location:** everything lives in its own folder, `reborn-website/`, which is the root of its **own git repository**. It has its own `package.json`, `README.md`, `.gitignore` (ignore `node_modules`, `.next`, `out`), and lockfile. It must not import anything from outside this folder, and it is completely separate from the Vatt website project.
- **Domain:** served at `https://{{REBORN_DOMAIN}}`, with `www.{{REBORN_DOMAIN}}` redirecting to it. Keep every URL, email and company detail in **one config file**, `src/config/site.ts`.
- **Quality bar:**
  - Lighthouse 95+ on all four categories, on mobile and desktop.
  - Semantic, accessible (WCAG AA), keyboard navigable.
  - Light and dark themes following the system setting.
  - Responsive from 360 px to 2560 px.
- **SEO:** per-page metadata (title, description, Open Graph, Twitter), OG images generated at build time as static files, `sitemap.xml`, `robots.txt`, favicon set, manifest, and `Organization` JSON-LD for Reborn plus a `SoftwareApplication` entry for Vatt.
- **No tracking** unless enabled in config (privacy-friendly only).

## 2. Who Reborn is (use only this; leave clearly marked placeholders for anything else)

- Reborn builds practical, fast, privacy-respecting software.
- The name stands for renewal: rebuilding everyday tools so they are simpler, faster and more honest.
- **First product: Vatt.** Do not invent team members, office addresses, customers, funding, partners, awards or statistics. Where such content would normally go, use placeholder blocks in config marked `// TODO(owner)`. If the owner has not filled them, hide them at build time.

**Facts about Vatt you may use** (do not claim anything beyond these):
- Remote desktop for Windows 10/11 as a single small app, with no installer and no sign-up. macOS and Linux are coming soon.
- Connect with a 9-digit ID and an auto-generated password. The person at the shared computer approves each connection by default.
- A visible red session bar with a Disconnect button is always shown on the shared computer.
- End-to-end encrypted: the relay server cannot see screen or sound.
- Built to stay responsive on slow internet, with sharp, pixel-perfect full screen.
- **Meeting mode:**
  - Hear a Zoom, Teams or Meet call running on the remote computer.
  - Speak into it with your own microphone.
  - Appear in it with your own camera as "Vatt Camera" (Windows 11).

## 3. Pages and sections

1. **Home (`/`)**
   - Hero: who Reborn is in one strong sentence, a short supporting line, and two buttons: "Meet Vatt, our first product" (to the Vatt site) and "About us".
   - **Featured product** section for Vatt, the most prominent block on the page:
     - Vatt's logo and wordmark, tagline and 3–4 key benefits, a stylised product visual (HTML/CSS/SVG, no stock photos).
     - "Available for Windows; macOS & Linux coming soon".
     - Buttons: "Visit vatt.{{REBORN_DOMAIN}}" and "Download for Windows" (URL from config).
   - "What we believe": 3–4 principles (speed, privacy and consent by default, honesty, simplicity), each with one sentence.
   - "What's next": a products roadmap teaser. Vatt is shown as Live (Windows); "Vatt for macOS" and "Vatt for Linux" as Coming soon; and one "More products in the works" card. Read all of these from config.
   - Contact call to action.
2. **About (`/about`)**: story, mission, principles, and placeholder team section (hidden unless filled in config).
3. **Products (`/products`)**: a card grid from config.
   - Vatt is the first card: status "Live – Windows", links to its site.
   - Future cards are shown as "Coming soon" or hidden.
   - `/products/vatt` is a short static page that summarises Vatt and links to `https://vatt.{{REBORN_DOMAIN}}`. It is **not** a duplicate of the product site.
4. **Contact (`/contact`)**:
   - Static-friendly form (name, email, message) that posts to a form service endpoint from config (for example Formspree). If none is configured, fall back to a `mailto:` link.
   - Client-side validation, plus success and error states.
5. **Legal:** `/privacy` and `/terms` as clearly marked drafts, with the company name from config.
6. **404 page** that matches the design.

**Global:**
- Header with logo, nav (Products, About, Contact) and a highlighted "Vatt" link to the subdomain.
- Footer with company info from config, a product list (Vatt), legal links, contact email, and © year.

## 4. Redirects and subdomain

- `/vatt` on the company site must go to `https://vatt.{{REBORN_DOMAIN}}/`. Provide it as a static fallback page (`app/vatt/page.tsx` with a `meta refresh` and a visible link). Also give host config examples (`_redirects` for Netlify/Cloudflare Pages, a `vercel.json` redirect, and a Caddy/Nginx snippet) in the README.
- `www.{{REBORN_DOMAIN}}` → `{{REBORN_DOMAIN}}` must be a permanent redirect; include the same host config examples.
- The README explains the DNS records needed for the apex domain, `www`, and `vatt.` (the Vatt site is a separate project and deployment).

## 5. Brand and design direction

- **Name:** "Reborn". Create an original, simple wordmark and icon (SVG) that hints at renewal: for example a loop or arrow turning into a new start. It must work at 16 px.
- **Look:** calm, premium and trustworthy. It should complement but not copy the Vatt site.
  - Vatt is the energetic product brand; Reborn is the steady parent brand.
  - Choose a restrained palette with one accent colour. Avoid clichéd purple gradients.
  - Use two typefaces at most, self-hosted through `next/font`.
- **Copy:** short, specific and honest. No buzzwords or invented numbers.

## 6. Deliverables

- The complete `reborn-website/` project. `npm install && npm run build` must succeed and output `out/`.
- `README.md`: local development, editing `src/config/site.ts` (company info, products list, links, form endpoint), building, deploying `out/` to a static host or an existing server behind Caddy/Nginx, DNS records, and the redirect setup from section 4.
- Initialise git in `reborn-website/` with one clean initial commit. Do **not** push; the owner adds the remote and pushes.
- **Before finishing:**
  - Run the build.
  - Fix all TypeScript and lint errors.
  - Check pages at 360 px and 1440 px.
  - Confirm there are no invented facts.

## 7. Values for `site.ts` (placeholders the owner fills)

```ts
export const site = {
  company: "Reborn",
  url: "https://{{REBORN_DOMAIN}}",
  tagline: "TODO(owner)",
  contactEmail: "hello@{{REBORN_DOMAIN}}",
  contactEndpoint: "", // e.g. https://formspree.io/f/xxxx ; empty = mailto fallback
  social: { linkedin: "", x: "", github: "" }, // empty = hidden
  products: [
    {
      name: "Vatt",
      status: "live", // live | soon
      platforms: "Windows · macOS & Linux coming soon",
      url: "https://vatt.{{REBORN_DOMAIN}}",
      downloadUrl: "https://helm.trademint.online/download/vatt.exe",
      summary: "Fast, private remote desktop that also works for meetings.",
    },
  ],
};
```
