# Vibe coding security checklist

Twelve checks for apps built with Lovable, Bolt, Cursor, Replit or Claude Code, with the commands to run each one. They start from the outside, with only the URL, the way a stranger would. Then they sign in as two ordinary users and see what each can do to the other.

Most of these apps use Supabase, so most commands are Supabase commands. Firebase gets its own check.

**Only run these against an app you own.** They read what any visitor could already read, and checks 8 and 10 change data, but only on your own test accounts. Testing someone else's app without permission is illegal in most countries, whatever the result.

## Before you start

You need a terminal with `curl` and `python3`, and three values from your app:

```bash
APP=https://yourapp.com
SB=https://YOUR-PROJECT.supabase.co
KEY=your-public-key   # anon key, or one starting with sb_publishable_
```

Both Supabase values are in your live app. Open it, open the browser's developer tools, go to the Network tab and reload. Any request to `supabase.co` shows the project URL, and its `apikey` header is the public key.

For checks 7 to 10, make two accounts in your own app, A and B, and put something private in A: a note, an order, an uploaded file.

```bash
login() { curl -s "$SB/auth/v1/token?grant_type=password" -H "apikey: $KEY" \
  -H 'content-type: application/json' -d "{\"email\":\"$1\",\"password\":\"$2\"}" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])'; }
A=$(login a@example.com 'password-a')
B=$(login b@example.com 'password-b')
```

---

## Keys

### 1. No secret keys in the JavaScript

Everything in your frontend bundle is public. Find the bundle files, then search them:

```bash
curl -s "$APP" | grep -oE '(src|href)="[^"]+\.js"'
curl -s "$APP/assets/index-XXXX.js" \
  | grep -oE 'sk_live_[A-Za-z0-9]+|rk_live_[A-Za-z0-9]+|sk-proj-[A-Za-z0-9_-]+|sk-ant-[A-Za-z0-9_-]+|sb_secret_[A-Za-z0-9_-]+|AKIA[A-Z0-9]{16}' \
  | sort -u
```

Any hit is a secret key. Old Supabase keys are JWTs (`eyJ...`), and the word `service_role` is encoded inside them, so searching for it finds nothing. Decode each one you find instead:

```bash
curl -s "$APP/assets/index-XXXX.js" | grep -oE 'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+' | sort -u
python3 -c 'import sys,base64,json;p=sys.argv[1].split(".")[1];print(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4))).get("role"))' PASTE_KEY
```

`anon` is fine. `service_role` means anyone can read, change and delete everything in your database. Don't paste a key you think is secret into a website that decodes JWTs.

**Fix:** rotate the key in the provider's dashboard first, then move the code that used it into a server function. Removing it from the code without rotating it does nothing: old copies of your bundle are cached and archived.

### 2. No secrets in public files

```bash
for p in /.env /.env.local /.env.production /.git/config; do
  echo "== $p"; curl -s "$APP$p" | head -3
done
```

Read what comes back. Most hosts answer every path with your app's HTML and status 200, so the status code tells you nothing. `KEY=value` lines or `[core]` mean the file is public.

Also open one of your `.js` files with `.map` added to the end. A source map gives away your original source code, comments included.

**Fix:** delete the files from the deployed folder, rotate anything they contained, and turn off source maps in production builds.

---

## Database

### 3. Every table gives a stranger nothing

Your table names are in the bundle: search it for `.from("`. Then ask each table for its row count with only the public key:

```bash
for t in profiles orders messages; do
  printf '%s ' "$t"
  curl -sI "$SB/rest/v1/$t?select=*" -H "apikey: $KEY" -H "Prefer: count=exact" \
    | grep -i content-range
done
```

The number after the `/` is how many rows a stranger can read. `*/0` is good, if the table actually has rows. `0-41/42` means anyone on the internet can read 42 rows. An error about permissions is good too.

**Fix:** turn on row level security for the table and write a policy that names who can read what, like `using ((select auth.uid()) = user_id)`. A policy that says `using (true)` is the same as no policy.

### 4. Views and functions too

Views and `security definer` functions can skip row level security. A table can pass check 3 and still leak through a view built on top of it. Run check 3 against every view name, then call every function you see in the Network tab as `rest/v1/rpc/...`:

```bash
curl -s -X POST "$SB/rest/v1/rpc/get_user_notes" -H "apikey: $KEY" \
  -H 'content-type: application/json' -d '{}'
```

Rows back, or an error that complains about a missing argument instead of permissions, means a stranger can call it.

**Fix:** set `security_invoker = true` on views (Postgres 15 and up), and use `auth.uid()` inside functions instead of an id the caller sends. For functions the app doesn't call, `revoke execute on function ... from public, anon, authenticated`. Leaving out `authenticated` keeps them open to anyone with an account.

### 5. Firebase rules aren't open

If the app uses Firebase instead, ask for data without signing in:

```bash
curl -s "https://PROJECT-default-rtdb.firebaseio.com/.json?shallow=true"
curl -s "https://firestore.googleapis.com/v1/projects/PROJECT/databases/(default)/documents/users"
curl -s "https://firebasestorage.googleapis.com/v0/b/PROJECT.appspot.com/o"
```

`Permission denied` is the answer you want. Data means your rules still say `allow read, write: if true`, which is what test mode sets.

### Check from inside your Supabase project

The checks above test from the outside. If you can open your Supabase dashboard, [`supabase-self-check.sql`](supabase-self-check.sql) looks for the same problems from the inside. Paste it into the SQL editor and run it. It only reads your schema and changes nothing. Each row it returns is one problem, with why it matters and the fix: tables with RLS off, policies that say `true`, views and functions that skip RLS, public buckets, storage policies that check only the bucket, and columns like `role` that users can change on their own row.

No rows means none of those were found. It can't see your frontend code, edge functions or auth settings, so run the outside checks too.

---

## Accounts

### 6. Sign-up needs a confirmed email

```bash
curl -s "$SB/auth/v1/settings" -H "apikey: $KEY" | python3 -c 'import sys,json;print(json.load(sys.stdin)["mailer_autoconfirm"])'
```

`True` means anyone can make an account with any address, without clicking a link. Then every rule that says "signed-in users only" really says "anyone only".

**Fix:** turn on email confirmation in Supabase under Authentication.

### 7. One user can't read another's data

The check most apps fail. As B, ask for everything that isn't B's:

```bash
B_ID=$(curl -s "$SB/auth/v1/user" -H "apikey: $KEY" -H "Authorization: Bearer $B" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
curl -s "$SB/rest/v1/profiles?select=*&id=neq.$B_ID" -H "apikey: $KEY" -H "Authorization: Bearer $B"
```

Do the same for every table that holds private data, using the column that names the owner (`user_id`, `owner_id`). Any of A's rows coming back is a leak. A common cause is a policy that checks `auth.uid() is not null`: it keeps strangers out and lets every user read everyone.

### 8. Users can't change what they shouldn't

If a table has `role`, `plan`, `credits` or `is_admin`, try to change it on B's own row:

```bash
curl -s -X PATCH "$SB/rest/v1/profiles?id=eq.$B_ID" -H "apikey: $KEY" -H "Authorization: Bearer $B" \
  -H 'content-type: application/json' -H 'Prefer: return=representation' -d '{"role":"admin"}'
```

If the row comes back with the new value, every user can give themselves admin. Set it back afterwards. Row rules decide which rows someone can edit, not which columns.

**Fix:** `revoke update on public.profiles from anon, authenticated;` then `grant update (display_name, avatar_url) on public.profiles to authenticated;` with only the columns users may edit. Or keep roles and plans in a separate table users can only read.

---

## Files

### 9. Private files stay private

List the buckets your app uses (search the bundle for `.storage.from("`), then check each one:

```bash
# As a stranger, and as B: can you list what's in it?
curl -s -X POST "$SB/storage/v1/object/list/uploads" -H "apikey: $KEY" \
  -H 'content-type: application/json' -d '{"prefix":"","limit":100}'
curl -s -X POST "$SB/storage/v1/object/list/uploads" -H "apikey: $KEY" -H "Authorization: Bearer $B" \
  -H 'content-type: application/json' -d '{"prefix":"A_USER_ID/","limit":100}'

# As B: can you download one of A's files?
curl -s -o /dev/null -w '%{http_code}\n' "$SB/storage/v1/object/authenticated/uploads/A_USER_ID/file.jpg" \
  -H "apikey: $KEY" -H "Authorization: Bearer $B"

# As a stranger: is the bucket public?
curl -s -o /dev/null -w '%{http_code}\n' "$SB/storage/v1/object/public/uploads/A_USER_ID/file.jpg"
```

A `200` on the last one means the bucket is public: every file in it is served to anyone with the link, whatever your storage policies say. For a private bucket, B should get an empty list for A's folder and an error for A's file.

**Fix:** make buckets that hold user uploads private, scope read policies to the user's own folder with `(storage.foldername(name))[1] = (select auth.uid())::text`, and hand out files with short-lived signed URLs.

---

## Payments and server code

### 10. The payment webhook checks its signature

Create an unpaid order as B through your app, then send your own webhook a fake "payment completed" event for it:

```bash
curl -s -X POST "$SB/functions/v1/payment-webhook" -H 'content-type: application/json' \
  -d '{"type":"checkout.session.completed","data":{"object":{"metadata":{"order_id":"B_ORDER_ID"}}}}'
```

Use the event shape your provider sends. If the order turns paid, anyone can give themselves your paid plan. Stripe, Paddle and Lemon Squeezy all sign their webhooks, and the code has to check the signature before it does anything.

### 11. API routes check who's asking

Call each `/api/` route or server function your app uses, first with no login, then as B asking for A's things:

```bash
curl -s "$APP/api/orders?user=A_USER_ID"
curl -s "$APP/api/orders?user=A_USER_ID" -H "Authorization: Bearer $B"
```

Server code often uses the Supabase secret key, which skips every database rule. So the route itself has to check who is asking. Data back is a leak.

---

## The site itself

### 12. HTTPS and security headers

```bash
curl -sI "http://${APP#https://}" | grep -i '^location'
curl -sI "$APP" | grep -iE '^(strict-transport-security|content-security-policy|x-frame-options|x-content-type-options|referrer-policy):'
```

Plain `http://` should redirect to `https://`, and all five headers should be there. These are the least urgent on the list and the quickest to fix, usually one config file on your host.

---

## What order to fix things in

Secrets first (1 and 2), because a leaked key can cost money by the hour. Then anything a stranger can read without signing in: 3, 4, 5 and the public half of 9. Then accounts, with email confirmation (6) before the rest, since it decides who counts as a stranger. Payments next. Headers last.

Run the list again after every big change the AI makes to your database, storage or payment code. That is when these come back.

## What this list won't catch

Business logic (can a user book a slot twice, spend credits twice), rate limits, anything behind an admin login, and problems that only show up with real data. The list finds the common leaks. It can't prove there are none.

---

The longer version of each check, with what we found when we ran them on a test app of our own, is at [vantir.dev/notes](https://vantir.dev/notes). If you'd rather have someone run them on your app and fix what comes back, that's what [Vantir](https://vantir.dev) does.

Licensed [CC BY 4.0](LICENSE). Copy it, change it, use it in your own docs; just link back.
