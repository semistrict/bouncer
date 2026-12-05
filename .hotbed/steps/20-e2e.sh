[ -f apps/bouncer/.dev.vars ] || printf "DEV_MODE=true\n" > apps/bouncer/.dev.vars
pnpm exec playwright install --with-deps chromium
