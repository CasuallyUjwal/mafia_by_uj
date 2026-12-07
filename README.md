# Mafia Online
Static site (no build step) using Supabase for auth, database and realtime.

## Files
index.html (game), config.js (public Supabase URL + publishable key), vercel.json, package.json,
schema.sql + security_patch.sql (run once in Supabase SQL Editor; not deployed).

## Supabase setup
1. Authentication > Providers: enable Anonymous sign-ins.
2. SQL Editor: run schema.sql, then security_patch.sql.
3. Authentication > URL Configuration: add your Vercel URL as Site URL.

## Deploy
Push these files to a GitHub repo, import it in Vercel, keep defaults (Framework: Other, no build command).

## Local
npm install && npm run dev

## Security
Only the publishable key is used. Never add service_role/secret keys to this project.
Libraries load from pinned CDN versions (supabase-js 2.45.4, qrcodejs 1.0.0).
