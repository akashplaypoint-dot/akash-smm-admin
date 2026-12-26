# SKY SMM Admin Panel 👑

Real, owner-only admin panel for the SKY SMM / AKASH SMM Panel business
(public site: https://skysmm.vercel.app). Controls the **same live data**
(Supabase tables `smm_profiles`, `smm_orders`, `smm_deposits`) and the same
BD SMM Panel upstream account.

## 🔐 Access — only Akash
- Login with **Continue with Google** or **email login link** (Firebase Auth,
  project `akash-smm-panel-8e1e3`).
- The server verifies every request's Firebase ID token (Google JWKS) **and**
  checks the email against `ADMIN_EMAILS` (default `akashplaypoint@gmail.com`).
  Anyone else gets **403**, no token gets **401**. No data is ever sent to
  non-admins — the login page itself contains no business data.

## 🎛️ What you can control
- **Dashboard:** total users, total user balance, orders (total + today),
  revenue, pending deposits, approved deposits, BD SMM upstream balance.
- **Deposits:** pending/approved/rejected bKash deposits, approve (credits the
  customer's balance atomically, double-approve blocked) / reject.
- **Users:** search by email, add/subtract balance (+/- amount, atomic).
- **Orders:** search, per-order status refresh / refill / cancel via BD SMM
  API, refresh-all unfinished orders.
- **Services:** full upstream catalog with search, buy price ($) and sell
  price (৳, markup included), refill/cancel badges.
- **Settings:** current markup %, dollar rate, bKash number, admin emails,
  API/DB connection status, upstream balance. (Env-based — change in Vercel
  Environment Variables of **both** projects, then redeploy.)

## 🚀 Deploy on Vercel (suggested domain: skysmm-admin.vercel.app)
1. Push this folder to a GitHub repo (e.g. `akashplaypoint-dot/akash-smm-admin`).
2. Vercel → Add New Project → import the repo → name it `skysmm-admin`.
3. Add Environment Variables (same values as the public panel project):
   `BDSMM_API_KEY`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`,
   `ADMIN_EMAILS=akashplaypoint@gmail.com`, `MARKUP_PERCENT=20`,
   `USD_BDT_RATE=120`, `BKASH_NUMBER=01719411980`.
   ⚠️ Never paste secret values in chat — type them directly in Vercel.
4. Deploy, open https://skysmm-admin.vercel.app
5. **Important:** Firebase Console → project `akash-smm-panel-8e1e3` →
   Authentication → Settings → **Authorized domains** → add
   `skysmm-admin.vercel.app` (otherwise Google/email login is blocked).
6. Login with akashplaypoint@gmail.com and check Dashboard numbers match.

## 🧪 Local test
```bash
npm install
npm start          # http://localhost:3000
curl localhost:3000/api/health
curl localhost:3000/api/admin/dashboard        # -> 401 (no login)
```
Without env vars the UI loads but admin API returns 401/503 — that is expected.

## Everything changeable (v2)
Run `settings.sql` once in Supabase SQL Editor (same project as public site).
Settings page: markup %, dollar rate, bKash number, min deposit.
Services page: per-service price ৳/1000 (e.g. 1000 followers), enable/disable,
custom name, reset to auto. Changes reach public site within ~30 seconds.
