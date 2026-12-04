# opr-worker

Stateless GitHub sign-in Worker for open peer review sites, such as the
[quarto-reviewer](https://github.com/mitchelloharawild/quarto-reviewer)
extension. It lets a static page sign a reviewer in with GitHub and get a
token that can reach **only one repository** (Discussions read/write), so the
browser can post reviews as GitHub Discussions directly.

Deployed at **https://opr.feverest.workers.dev** for the **OPR coordinator**
GitHub App (`https://github.com/apps/opr-coordinator`).

- How sites integrate: [`docs/API.md`](docs/API.md)
- Endpoint spec: [`docs/openapi.yaml`](docs/openapi.yaml)

## How it keeps sites apart

1. Each participating repo (public) lists the origins allowed to sign in for
   it in `.github/peer-review.json`, e.g. `{ "origins": ["https://alice.github.io"] }`.
2. `GET /callback` (GitHub's redirect target) refuses unless the page it is
   returning to is on a listed origin, then returns there with the code and
   an HMAC **ticket** binding the code to that repo and repo id.
3. `POST /token` checks the ticket, then exchanges the code with
   `repository_id`, which restricts the token to that repo.
4. Because GitHub silently ignores `repository_id` when the app or user can't
   access the repo, the Worker then asks GitHub which repositories the new
   token reaches, and requires exactly the expected one. Otherwise it revokes
   the token and fails with `scope_check_failed`.

Refresh tokens are discarded; tokens last 8 hours. Nothing is stored or
logged. The only secret is the GitHub App client secret, which also keys the
ticket HMAC.

## GitHub App settings

- Callback URL: `https://opr.feverest.workers.dev/callback`
- Expire user authorization tokens: on
- Webhook: off
- Repository permissions: Discussions read and write (Metadata read-only is implied)
- Installable by: any account

## Develop

```sh
npm install
npm test          # unit tests, GitHub faked, no network
npm run check     # bundle without uploading
npm run dev       # local Worker on :8787 (needs .dev.vars with GITHUB_CLIENT_SECRET)
```

## Deploy

Pushes to `main` run the tests, then deploy with
[`.github/workflows/deploy.yml`](.github/workflows/deploy.yml). One-time setup:

1. GitHub repo secrets, in a `production` environment:
   `CLOUDFLARE_API_TOKEN` (Workers Scripts: Edit) and `CLOUDFLARE_ACCOUNT_ID`.
2. The secrets, set once on the Worker (persist across deploys):

   ```sh
   npx wrangler secret put GITHUB_CLIENT_SECRET

   # Optional: enable Ed25519 `anon_pass` issuance for anonymous reviews
   openssl rand -base64 32 | npx wrangler secret put SIGNIN_ANON_KEY
   openssl genpkey -algorithm ED25519 -out anon-issuer-private.pem
   openssl pkey -in anon-issuer-private.pem -pubout -out anon-issuer-public.pem
   npx wrangler secret put ANON_ISSUER_PRIVATE_KEY < anon-issuer-private.pem
   # Configure anon-issuer-public.pem as ANON_ISSUER_PUBLIC_KEY on the review service worker.
   ```

To deploy by hand: `npm run deploy`.
