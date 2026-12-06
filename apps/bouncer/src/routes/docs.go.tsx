import { createFileRoute } from "@tanstack/react-router";
import { C, CodeCard, DocsPageHeader, ProseCard } from "@/components/DocsContent";
import { GO_GENERATE_KEY, GO_MANAGEMENT, GO_NATIVE_CLI, GO_WEB_APP } from "@/lib/docs-snippets";

export const Route = createFileRoute("/docs/go")({
  component: DocsGoPage,
});

function DocsGoPage() {
  return (
    <div className="space-y-6">
      <DocsPageHeader title="Go SDK">
        <p>
          <C>github.com/semistrict/bouncer/packages/client-go</C>: standard library only (
          <C>net/http</C>, <C>crypto/mldsa</C>, <C>crypto/mlkem</C>, <C>crypto/hkdf</C>). With{" "}
          <C>Options.OriginKey</C> the client is your web app; without it, a native client of{" "}
          <C>Options.Origin</C>.
        </p>
      </DocsPageHeader>

      <CodeCard title="Origin key" code={GO_GENERATE_KEY} />
      <CodeCard
        title="Web app"
        description="WellKnownHandler serves bouncer.json; ExchangeCode and Refresh sign a client assertion and verify the ML-DSA-65 id_token."
        code={GO_WEB_APP}
      />
      <CodeCard
        title="Management API"
        description="Every method takes optional CallOptions; bouncer.ActingUser(sub) sends Bouncer-Act-Sub."
        code={GO_MANAGEMENT}
      />
      <CodeCard
        title="CLI (native client)"
        description="See packages/client-go/examples/cli. The web app's policy must set NativeClients: true."
        code={GO_NATIVE_CLI}
      />

      <ProseCard title="Reference">
        <p>
          <strong className="text-foreground">Options:</strong> <C>Origin</C>, <C>OriginKey</C>,{" "}
          <C>RedirectURI</C>, <C>OfflineAccess</C>, <C>HTTPClient</C>, <C>JWKSCacheTTL</C>, and
          the policy fields <C>Name</C>, <C>Waitlist</C>, <C>WaitlistMode</C>, <C>Admins</C>,{" "}
          <C>AllowedDomains</C>, <C>Orgs</C>, <C>DefaultRole</C>, <C>MultipleRoles</C>,{" "}
          <C>Roles</C>, <C>RequestName</C>, <C>RequestUsername</C>, <C>MinAge</C>,{" "}
          <C>NativeClients</C>, <C>AccessTokenFormat</C>.
        </p>
        <p>
          <strong className="text-foreground">Sign-in:</strong> <C>AuthorizationURL</C>,{" "}
          <C>ExchangeCode</C>, <C>Refresh</C>, <C>RefreshWithOrg</C>, <C>LoginCLI</C>,{" "}
          <C>LoginDevice</C>, <C>StartDeviceLogin</C>, <C>PollDeviceLogin</C>,{" "}
          <C>VerifyIDToken</C>, <C>VerifyAccessToken</C> (opaque tokens via <C>Introspect</C>,
          at+jwt offline), <C>UserInfo</C>, <C>Revoke</C>,{" "}
          <C>LogoutURL</C>, <C>Logout</C>.
        </p>
        <p>
          <strong className="text-foreground">App identity:</strong> <C>WellKnownHandler</C>,{" "}
          <C>WellKnownBouncerJSON</C>, <C>AppToken</C>, and the helpers{" "}
          <C>GenerateOriginKeyPair</C>, <C>DeriveOriginKeyPair</C>, <C>SignClientAssertion</C>,{" "}
          <C>SealPolicy</C>.
        </p>
        <p>
          <strong className="text-foreground">Management:</strong> <C>ListOrgs</C>,{" "}
          <C>CreateOrg</C>, <C>GetOrg</C>, <C>UpdateOrg</C>, <C>DeleteOrg</C>,{" "}
          <C>ListOrgMembers</C>, <C>AddOrgMember</C>, <C>UpdateOrgMember</C>,{" "}
          <C>RemoveOrgMember</C>, <C>ListOrgRoles</C>, <C>UpsertOrgRole</C>, <C>DeleteOrgRole</C>,{" "}
          <C>ListOrgInvitations</C>, <C>CreateOrgInvitation</C>, <C>RevokeOrgInvitation</C>.
          Errors are <C>*bouncer.Error</C> with <C>Code</C>, <C>Description</C> and{" "}
          <C>StatusCode</C>.
        </p>
      </ProseCard>
    </div>
  );
}
