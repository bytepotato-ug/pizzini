# pizzini.app

Static website, English (binding, `/`) and German (`/de/`), no dependencies. Pages: start, business (pilot programme),
security, journalists, December 2026 (`/2026-12/`, the news of early December 2026 with dated sources, the timeline and the layer table "what if today's curves fall"), compare (Signal, WhatsApp, Threema Work, Wire, Element, every cell with a dated source), support,
terms, privacy, imprint. Plus `/.well-known/security.txt` (RFC 9116), `robots.txt`, `sitemap.xml`, `llms.txt`.

- Source: `src/text.mjs` (texts of the new pages, comparison table and its sources), `src/chats.mjs` (the ten example
  conversations), `src/render.mjs` (markup), `content.mjs` (support, terms, privacy, imprint, written separately),
  `site.css`, `chat.js` (the only script, progressive enhancement), `fonts/`, `static/` (icons, share images),
  `build.mjs` (build and checks). `node web/build.mjs` writes `web/dist` (not committed) and regenerates `pizzini.caddy`.
- **Every technical statement on the new pages comes from `docs/SECURITY-MODEL.md`, `README.md`, `docs/PROTOCOL.md` or
  the code**, and the pages say "beta", "no external audit" and "one operator" where that matters. When the model
  changes, change `src/text.mjs` in the same commit. Statements about other messengers carry a source number and the
  date we read the source; "no public statement found" means just that. Update the table and its sources together.
- **Design:** deep ink blue, warm paper, one gold accent (the seal), light and dark equal. The chat windows copy the app
  (system fills, rounded bubbles). Headings Bricolage Grotesque, text Inter, both SIL OFL, self-hosted (`fonts/README.md`).
  No `max-width` on text or boxes: the `.wrap` container is the one limit.
- **Share images** (`static/og/<lang>.png`, 1200 x 630) are made in a real browser: `node web/tools/og.mjs`. The build
  stops when one is missing or no longer fits its texts.
- **Contact data (name, address, mail) is never in this public repository.** It is read from the file named in
  `KONTAKT_WERTE` (default: the house file `~/Software/BytePotato/kontakt/kontakt-werte.json` on the operator's Macs).
  The pages carry placeholders; the values are filled in on the four legal pages only, as plain text. Everywhere else
  the build stops if a value shows up (this includes invented phone numbers in the demo: they must not start with the
  operator's prefix). CI builds with the fake values in `test/`. The pilot programme therefore points to the imprint
  instead of publishing an address.
- The legal pages answer every automated client with 403 (search engines, AI crawlers, curl, empty User-Agent), are
  `noindex`, and are not in the sitemap (Kontaktschutz, version 2).
- No cookies, no `localStorage`, no external resources, no tracking. The one script only adds tabs, the message reveal,
  the year slider and the sealing animation; without it every page is complete. No access logs (Caddy has no `log` block).
- The start page reads `transparency-log.ndjson` at build time and runs `scripts/verify-transparency-log.sh` when
  OpenSSL 3.5+ and `jq` are present; a failing signature stops the build.

Host: `web-1` (Caddy, `/etc/caddy/pizzini.caddy`, files under `/var/www/pizzini.app`), behind Cloudflare with a
Cloudflare origin certificate. Deploy after a change:

    scripts/deploy/deploy-pizzini-app.sh

The script backs up the old state on the server under `/root/bak-pizzini-app/`, validates Caddy, reloads, checks the
result on the server and restores the old state if a check fails. After a deploy the workflow "Purge Cloudflare cache"
(`web-purge.yml`) empties the edge cache; HTML is revalidated and assets carry a content hash, so it is optional.

`scripts/check-security-txt.sh` runs in CI and fails when a required field is missing or `Expires` is less than 60
days away. Renew the date (at most one year ahead, RFC 9116 section 2.5.5) and deploy.
