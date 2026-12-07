# Cold Audit Log Archive (Cloudflare Basin Pipelines → R2 Iceberg)

Bouncer writes every audit event synchronously to its dedicated, monthly time-sharded `AuditLogDO` (for instant read-your-own-writes, fail-closed impersonation logging, and per-app isolation) and asynchronously tees a copy via `waitUntil(...)` to the optional `AUDIT_LOG_STREAM` Basin Pipeline binding for unlimited, immutable long-term storage in R2.

## One-time Provisioning

1. Create an R2 bucket and enable Basin Catalog on it:

```bash
pnpm --filter @bouncer/web exec wrangler r2 bucket create bouncer-audit-logs
pnpm --filter @bouncer/web exec wrangler basin catalog enable bouncer-audit-logs
```

2. Create the structured stream, Iceberg sink, and pipeline:

```bash
pnpm --filter @bouncer/web exec wrangler basin pipelines streams create bouncer_audit_logs_stream \
  --schema-file basin/audit-logs.schema.json

pnpm --filter @bouncer/web exec wrangler basin pipelines sinks create bouncer_audit_logs_sink \
  --type r2-data-catalog \
  --bucket bouncer-audit-logs \
  --namespace bouncer \
  --table audit_logs \
  --catalog-token "$BASIN_CATALOG_TOKEN" \
  --compression zstd \
  --roll-interval 300

pnpm --filter @bouncer/web exec wrangler basin pipelines create bouncer_audit_logs_pipeline \
  --sql "INSERT INTO bouncer_audit_logs_sink SELECT * FROM bouncer_audit_logs_stream"
```

3. Get the stream ID (`pnpm --filter @bouncer/web exec wrangler basin pipelines streams list`), uncomment the `pipelines` block in `apps/bouncer/wrangler.jsonc`, and set `"stream": "<STREAM_ID>"`:

```jsonc
"pipelines": [
  {
    "stream": "<STREAM_ID>",
    "binding": "AUDIT_LOG_STREAM"
  }
]
```

4. Redeploy (`pnpm run deploy` in apps/bouncer, or push to main for the CI deploy). Historical events are then queryable with Basin SQL against `bouncer.audit_logs` (note `__ingest_ts` is added automatically by Basin Pipelines, and `id` can be used to deduplicate any retried idempotent writes).
