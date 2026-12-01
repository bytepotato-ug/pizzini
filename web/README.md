# pizzini.app

The domain serves exactly one file, `/.well-known/security.txt`
(RFC 9116), from this folder. Every other path redirects to the GitHub
repository; there is no website.

Host: `web-1` (Caddy, `/etc/caddy/pizzini.caddy`, files under
`/var/www/pizzini.app`), behind Cloudflare with a Cloudflare origin
certificate. Deploy after a change:

    scripts/deploy/deploy-pizzini-app.sh

`scripts/check-security-txt.sh` runs in CI and fails when a required
field is missing or `Expires` is less than 60 days away. Renew the date
(at most one year ahead, RFC 9116 section 2.5.5) and deploy.
