// Command cli signs in to a web app from the terminal as one of its native clients.
//
// The app at -origin must publish /.well-known/bouncer.json with "native_clients": true in its
// policy. The CLI holds no key: it uses the app's origin as client_id and proves possession of
// the login with PKCE (loopback) or the device code.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	bouncer "github.com/semistrict/bouncer/packages/client-go"
)

func main() {
	origin := flag.String("origin", "https://cli-go.semistrict.com", "https origin of the web app this CLI belongs to")
	useDevice := flag.Bool("device", false, "Use the Device Code Flow instead of a localhost loopback redirect")
	flag.Parse()

	client, err := bouncer.New(bouncer.Options{
		Origin:        *origin,
		OfflineAccess: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	var auth *bouncer.AuthResult
	if *useDevice {
		auth, err = client.LoginDevice(ctx, func(d bouncer.DeviceAuth) {
			fmt.Printf("Visit %s and enter code: %s\n", d.VerificationURI, d.UserCode)
			fmt.Printf("Or open: %s\n", d.VerificationURIComplete)
		})
	} else {
		auth, err = client.LoginCLI(ctx, func(authURL string) {
			fmt.Println("Open in browser:", authURL)
		})
	}
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Signed in: sub=%s role=%s client_auth=%s has_refresh=%v\n",
		auth.User.Sub, auth.User.Role, auth.Claims.ClientAuth, auth.RefreshToken != "")
}
