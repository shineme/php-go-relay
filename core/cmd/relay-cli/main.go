package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"phprelay/core/relay"
)

func main() {
	var (
		endpoint   = flag.String("endpoint", "", "Remote relay.php URL (required)")
		secret     = flag.String("secret", "", "Shared secret matching RELAY_SECRET in relay.php (required)")
		listen     = flag.String("listen", "127.0.0.1:18080", "Local gateway listen address")
		encrypt    = flag.Bool("encrypt", true, "Enable AES-256-GCM payload encryption")
		insecure   = flag.Bool("insecure", false, "Skip TLS certificate verification for relay endpoint")
		timeout    = flag.Int("timeout", 20, "Upstream timeout in seconds")
		pingOnly    = flag.Bool("ping", false, "Ping the remote PHP relay node and exit")
		forwardURL  = flag.String("forward", "", "Forward a single GET request to this URL and exit")
		connectMITM = flag.Bool("connect-mitm", false, "Enable experimental local HTTPS CONNECT termination (requires manually trusting local CA)")
		caDir       = flag.String("ca-dir", "", "Directory for local CA cert/key (default: OS config dir/php-relay/ca)")
	)
	flag.Parse()

	if *endpoint == "" || *secret == "" {
		fmt.Fprintln(os.Stderr, "Usage: relay-cli -endpoint https://host/relay.php -secret <SECRET> [-listen 127.0.0.1:18080] [-encrypt=true] [-ping] [-forward URL]")
		os.Exit(2)
	}

	profile := relay.Profile{
		ID:                 "cli",
		Name:               "CLI Node",
		Endpoint:           *endpoint,
		Secret:             *secret,
		Encrypt:            *encrypt,
		TimeoutSec:         *timeout,
		FollowRedirects:    true,
		InsecureSkipVerify: *insecure,
	}

	client, err := relay.NewClient(profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Invalid config: %v\n", err)
		os.Exit(1)
	}

	if *pingOnly {
		res := client.Ping(context.Background())
		enc, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(enc))
		if !res.Ok {
			os.Exit(1)
		}
		return
	}

	if *forwardURL != "" {
		res, err := client.Forward(context.Background(), relay.ForwardRequest{
			Method: "GET",
			URL:    *forwardURL,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Forward failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "HTTP %d | remote=%dms total=%dms bytes=%d final=%s\n",
			res.Status, res.RemoteMs, res.TotalMs, len(res.Body), res.FinalURL)
		_, _ = os.Stdout.Write(res.Body)
		return
	}

	srv := relay.NewServer(func(entry relay.LogEntry) {
		nodeTag := entry.NodeName
		if entry.FailedOver {
			nodeTag += " (failover)"
		}
		if entry.Error != "" {
			fmt.Printf("[%s] %-9s %-6s %s -> %d (%dms) ERR: %s\n",
				entry.Time, entry.Mode, entry.Method, entry.TargetURL, entry.Status, entry.DurationMs, entry.Error)
		} else {
			fmt.Printf("[%s] %-9s %-6s [%s] %s -> %d (%dms, ↑%dB ↓%dB)\n",
				entry.Time, entry.Mode, entry.Method, nodeTag, entry.TargetURL, entry.Status, entry.DurationMs, entry.BytesIn, entry.BytesOut)
		}
	})

	opts := relay.ServerOptions{}
	if *connectMITM {
		dir := *caDir
		if dir == "" {
			dir, err = relay.DefaultCADir()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Resolve CA dir failed: %v\n", err)
				os.Exit(1)
			}
		}
		ca, err := relay.LoadOrCreateCA(dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Load/create local CA failed: %v\n", err)
			os.Exit(1)
		}
		info := ca.Info()
		opts.EnableConnectMITM = true
		opts.CA = ca
		fmt.Printf("HTTPS CONNECT termination ENABLED (experimental)\n")
		fmt.Printf("  Local CA Cert : %s\n", info.CertPath)
		fmt.Printf("  Fingerprint   : %s\n", info.Fingerprint)
		fmt.Printf("  Note          : Manually trust ca.crt in your OS/browser or pass --cacert to curl.\n")
	}

	if err := srv.StartWithOptions(*listen, profile, opts); err != nil {
		fmt.Fprintf(os.Stderr, "Start failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("php-relay local gateway listening on http://%s\n", srv.Status().ListenAddr)
	fmt.Printf("  Health  : http://%s/__relay/health\n", srv.Status().ListenAddr)
	fmt.Printf("  Gateway : http://%s/__relay/proxy?url=https://httpbin.org/get\n", srv.Status().ListenAddr)
	fmt.Printf("  Prefix  : http://%s/__relay/r/https/httpbin.org/get\n", srv.Status().ListenAddr)
	fmt.Println("Press Ctrl+C to stop.")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Stop(ctx)
}
