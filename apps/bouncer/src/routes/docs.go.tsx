import { createFileRoute } from "@tanstack/react-router";
import { CodeCard } from "@/components/DocsContent";

export const Route = createFileRoute("/docs/go")({
  component: DocsGoPage,
});

const GO_SNIPPET = `package main

import (
	"context"
	"fmt"
	"log"

	bouncer "github.com/semistrict/bouncer/packages/client-go"
)

func main() {
	client, err := bouncer.New(bouncer.Options{
		Origin:        "http://127.0.0.1",
		Waitlist:      true,
		Admins:        []string{"alice@example.com"},
		OfflineAccess: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	// Desktop CLI loopback flow (starts ephemeral 127.0.0.1:0 callback server):
	auth, err := client.LoginCLI(context.Background(), func(url string) {
		fmt.Println("Open in browser:", url)
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Signed in: sub=%s role=%s\\n", auth.User.Sub, auth.User.Role)

	// Or headless/SSH Device Code Flow:
	// auth, err := client.LoginDevice(ctx, func(d bouncer.DeviceAuth) {
	//     fmt.Printf("Visit %s and enter code %s\\n", d.VerificationURI, d.UserCode)
	// })

	// Later, rotate refresh token (ML-DSA-65 + config_id verified automatically):
	refreshed, err := client.Refresh(context.Background(), auth.RefreshToken)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Refreshed sub:", refreshed.User.Sub)

	// Sign out (revokes tokens and returns browser /oauth/logout URL):
	logoutURL, err := client.Logout(context.Background(), bouncer.LogoutOptions{
		RefreshToken:          refreshed.RefreshToken,
		IDTokenHint:           refreshed.IDToken,
		PostLogoutRedirectURI: "https://myapp.com/",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Logout URL:", logoutURL)
}`;

function DocsGoPage() {
  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <h1 className="font-display text-3xl tracking-tight">Go Client</h1>
        <p className="text-sm text-muted-foreground leading-relaxed">
          Located in <code className="font-mono font-semibold text-foreground">packages/client-go</code>{" "}
          — zero external dependencies (pure Go standard library: <code className="font-mono">net/http</code>,{" "}
          <code className="font-mono">crypto/mldsa</code>, <code className="font-mono">crypto/sha256</code>).
          Automatically verifies Post-Quantum ML-DSA-65 JWKS signatures and <code className="font-mono">config_id</code>.
        </p>
      </div>

      <CodeCard
        title="Go CLI & Refresh Token example"
        description="Supports web OAuth (AuthorizationURL + ExchangeCode), LoginCLI(), LoginDevice(), Refresh(), Revoke(), LogoutURL(), Logout(), and, for resource servers, VerifyAccessToken() (opaque tokens via Introspect(), at+jwt offline)."
        code={GO_SNIPPET}
      />
    </div>
  );
}
