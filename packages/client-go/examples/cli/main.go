package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	bouncer "github.com/semistrict/bouncer/packages/client-go"
)

func main() {
	useDevice := flag.Bool("device", false, "Use headless Device Code Flow instead of localhost loopback")
	flag.Parse()

	origin := "http://127.0.0.1"
	if *useDevice {
		origin = "https://cli-go.semistrict.com"
	}

	client, err := bouncer.New(bouncer.Options{
		Origin:        origin,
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

	fmt.Printf("Signed in: sub=%s role=%s has_refresh=%v\n", auth.User.Sub, auth.User.Role, auth.RefreshToken != "")
}
