import { createFileRoute } from "@tanstack/react-router";
import { C, CodeCard, DocsPageHeader, ProseCard } from "@/components/DocsContent";
import {
  RUST_GENERATE_KEY,
  RUST_NATIVE_CLI,
  RUST_SERVE_WELL_KNOWN,
  RUST_WEB_APP,
} from "@/lib/docs-snippets";

export const Route = createFileRoute("/docs/rust")({
  component: DocsRustPage,
});

function DocsRustPage() {
  return (
    <div className="space-y-6">
      <DocsPageHeader title="Rust SDK">
        <p>
          The <C>bouncer-client</C> crate (<C>packages/client-rust</C>, imported as{" "}
          <C>bouncer_client</C>): async on <C>reqwest</C> + <C>tokio</C>, with <C>fips204</C>{" "}
          ML-DSA-65 and <C>fips203</C> ML-KEM-768. With <C>origin_key: Some(..)</C> the client is
          your web app; with <C>None</C>, a native client of <C>origin</C>.
        </p>
      </DocsPageHeader>

      <CodeCard title="Origin key" code={RUST_GENERATE_KEY} />
      <CodeCard
        title="Serve /.well-known/bouncer.json"
        description="well_known_bouncer_json() builds the document; serve it with WELL_KNOWN_RESPONSE_HEADERS at WELL_KNOWN_PATH."
        code={RUST_SERVE_WELL_KNOWN}
      />
      <CodeCard
        title="Web app and management API"
        description="exchange_code and refresh sign a client assertion and verify the ML-DSA-65 id_token. management(act_sub) uses the cached app token."
        code={RUST_WEB_APP}
      />
      <CodeCard
        title="CLI (native client)"
        description="See packages/client-rust/examples/cli.rs. The web app's policy must set native_clients: true."
        code={RUST_NATIVE_CLI}
      />

      <ProseCard title="Reference">
        <p>
          <strong className="text-foreground">BouncerOptions:</strong> <C>origin</C>,{" "}
          <C>origin_key</C>, <C>redirect_uri</C>, <C>offline_access</C>, <C>jwks_cache_ttl</C>,
          and the policy fields <C>name</C>, <C>waitlist</C>, <C>waitlist_mode</C>,{" "}
          <C>admins</C>, <C>allowed_domains</C>, <C>orgs</C>, <C>default_role</C>,{" "}
          <C>multiple_roles</C>, <C>roles</C>, <C>request_name</C>, <C>request_username</C>,{" "}
          <C>min_age</C>, <C>native_clients</C>, <C>access_token_format</C>.
        </p>
        <p>
          <strong className="text-foreground">Sign-in:</strong> <C>authorization_url</C>,{" "}
          <C>exchange_code</C>, <C>refresh</C>, <C>refresh_in_org</C>, <C>login_cli</C>,{" "}
          <C>login_device</C>, <C>start_device_login</C>, <C>poll_device_login</C>,{" "}
          <C>verify_id_token</C>, <C>verify_access_token</C> (opaque tokens via{" "}
          <C>introspect</C>, at+jwt offline), <C>user_info</C>, <C>revoke</C>,{" "}
          <C>logout_url</C>, <C>logout</C>.
        </p>
        <p>
          <strong className="text-foreground">App identity:</strong>{" "}
          <C>well_known_bouncer_json</C>, <C>app_token</C>, <C>OriginKeyConfig::generate</C>,{" "}
          <C>OriginKey::derive</C>, <C>sign_client_assertion</C>, <C>seal_policy</C>.
        </p>
        <p>
          <strong className="text-foreground">Management:</strong>{" "}
          <C>management(act_sub)</C> returns a handle with <C>list_orgs</C>, <C>create_org</C>,{" "}
          <C>get_org</C>, <C>update_org</C>, <C>delete_org</C>, <C>list_org_members</C>,{" "}
          <C>add_org_member</C>, <C>update_org_member</C>, <C>remove_org_member</C>,{" "}
          <C>list_org_roles</C>, <C>upsert_org_role</C>, <C>delete_org_role</C>,{" "}
          <C>list_org_invitations</C>, <C>create_org_invitation</C>,{" "}
          <C>revoke_org_invitation</C>. Errors are <C>BouncerError</C>; <C>.code()</C> and{" "}
          <C>.status()</C> expose Bouncer&apos;s error code and HTTP status.
        </p>
      </ProseCard>
    </div>
  );
}
