# Production-style deployment (educational prototype)

This setup serves the existing Flask app through Caddy with automatic HTTPS and round-robin balancing to two Gunicorn instances. It is intended for a small, single-host demonstration only. It does not make this prototype suitable or certified for public elections.

## Prerequisites

- A Linux server with Docker Engine and Docker Compose v2.
- A domain name with an `A` record (and, if used, `AAAA` record) pointing to the server. Allow inbound TCP 80/443 and UDP 443.
- Cloudflare Turnstile site and secret keys registered for the exact hostname. The app validates each token server-side and fails closed when validation is unavailable.
- DigiLocker partner credentials and an approved app/registered callback URI if using DigiLocker. Sandbox values are not production credentials.

## Configure and start

1. Copy `.env.production.example` to `.env` and set `DOMAIN`, Turnstile keys/hostname, and a unique random `ELECTION_KEY_PASSPHRASE` of at least 16 characters. Keep `.env` private; it is ignored by Git. Never paste secrets into chat or commit them.
2. Set `DIGILOCKER_REDIRECT_URI` to `https://YOUR_DOMAIN/login/digilocker/callback`, then register that exact URI with the DigiLocker partner application. Add the partner client ID/secret only to `.env`. With `LOCAL_DEMO_MODE=0` (the default), sign-in requires these provider credentials; the hosted login page does not offer local password sign-in until they are configured.
3. Point DNS at the server and wait for it to resolve before starting Caddy.
4. Run `docker compose up -d --build`. Caddy obtains and renews the HTTPS certificate. Check `docker compose ps` and `docker compose logs -f caddy web1 web2`.
5. Create the initial administrator interactively: `docker compose exec web1 python create_admin.py`. The password is not echoed. On first DigiLocker sign-in, link this pre-created account with its username/password. This bootstrap script refuses to create another admin if one already exists.
6. Sign in and create elections/candidates through the existing administrator UI. Do not run `init_demo.py`; it seeds public demo credentials and is only for local classroom use.

For a controlled classroom demo only, `LOCAL_DEMO_MODE=1` enables local password sign-in, self-service voter sign-up, and the prototype's fixed sample OTP. Although Turnstile and password lockout still apply, the fixed OTP is not a real second factor. Do not use this mode for sensitive or official use, and do not present it as secure public voter authentication.

To stop the stack without deleting data: `docker compose down`. Do not use `docker compose down -v` unless you intend to permanently delete the database and key volume. Make encrypted offline backups of the data volume, especially `/data/keys`; the key passphrase alone cannot recover lost private keys. This deployment starts with a fresh persistent volume and does not import local demo accounts/data.

## What is and is not protected

- Browser-to-Caddy transport uses HTTPS/TLS. Caddy forwards requests over the private Docker network to Gunicorn. Secure session cookies and trusted-proxy handling are enabled in this deployment.
- Turnstile is shown on supported authentication forms and verified by Flask against Cloudflare Siteverify. Register the exact deployed hostname.
- Admin authorization remains enforced by server-side Flask role checks. The administrator bootstrap is interactive and does not expose an admin sign-up route.
- The existing ballot format uses AES-256-GCM and RSA-3072/OAEP, but the browser submits a candidate ID to Flask and Flask encrypts it. This is server-side ballot encryption, not voter-to-server end-to-end encryption. The private key and tally operation are available to the trusted server/admin flow. This setup does not change that trust model or add independent/threshold tallying.
- Both app instances share one SQLite database and the same keys on one Docker host. This is a simple same-host load balancer, not a multi-region/high-availability design. Do not run multiple hosts against SQLite. For that, migrate to a transactional shared database and managed shared secrets/key storage with backup and concurrency review.

## Updating

Back up the data volume first, then run `docker compose up -d --build`. Preserve `/data` across image updates. Do not regenerate keys when an existing database has ballots.
