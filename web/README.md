# pizzini.app

Static website with a start page, support, terms, privacy policy and imprint, in English and German
(`/`, `/support/`, `/terms/`, `/privacy/`, `/imprint/` and `/de/`, `/hilfe/`, `/nutzungsbedingungen/`,
`/datenschutz/`, `/impressum/`). Plus `/.well-known/security.txt` (RFC 9116).

- Source: `content.mjs` (all texts), `site.css`, `static/` (icons), `build.mjs` (build and checks, no dependencies).
  `node web/build.mjs` writes `web/dist` (not committed) and regenerates `pizzini.caddy`.
- **Contact data (name, address, mail) is never in this public repository.** It is read from the file named in
  `KONTAKT_WERTE` (default: the house file `~/Software/BytePotato/kontakt/kontakt-werte.json` on the operator's Macs).
  The pages carry placeholders; the values are filled in on the four legal pages only, as plain text. Everywhere else
  the build stops if a value shows up. CI builds with the fake values in `test/`.
- The legal pages answer every automated client with 403 (search engines, AI crawlers, curl, empty User-Agent), are
  `noindex`, and are not in the sitemap (Kontaktschutz, version 2).
- No cookies, no `localStorage`, no scripts, no external resources. No access logs (Caddy has no `log` block).

Host: `web-1` (Caddy, `/etc/caddy/pizzini.caddy`, files under `/var/www/pizzini.app`), behind Cloudflare with a
Cloudflare origin certificate. Deploy after a change:

    scripts/deploy/deploy-pizzini-app.sh

The script backs up the old state on the server under `/root/bak-pizzini-app/`, validates Caddy, reloads, checks the
result on the server and restores the old state if a check fails. After a deploy the workflow "Purge Cloudflare cache"
(`web-purge.yml`) empties the edge cache; HTML is revalidated and assets carry a content hash, so it is optional.

`scripts/check-security-txt.sh` runs in CI and fails when a required field is missing or `Expires` is less than 60
days away. Renew the date (at most one year ahead, RFC 9116 section 2.5.5) and deploy.
