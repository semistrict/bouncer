# The e2e dev server's local config (e2e/support/dev-vars.ts): DEV_MODE and SUPERADMIN_EMAIL.
f=apps/bouncer/.dev.vars
touch "$f"
grep -q '^DEV_MODE=' "$f" || printf "DEV_MODE=true\n" >> "$f"
grep -q '^SUPERADMIN_EMAIL=' "$f" || printf "SUPERADMIN_EMAIL=superadmin@example.com\n" >> "$f"
pnpm exec playwright install --with-deps chromium
