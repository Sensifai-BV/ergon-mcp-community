package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	connectorv1 "github.com/sensifai/industrial-mcp/connectors/opcua-go/gen/sensifai/connector/v1"
	"google.golang.org/grpc"
)

func main() {
	udsPath := flag.String("uds", "", "Unix domain socket path")
	opcuaURL := flag.String("opcua-url", "opc.tcp://127.0.0.1:14840/", "OPC UA endpoint URL")
	trustedCertDER := flag.String("trusted-cert-der", "", "Comma-separated pinned server DER cert paths")
	clientCert := flag.String("client-cert", "", "Optional PEM client cert path")
	clientKey := flag.String("client-key", "", "Optional PEM client key path")
	rejectedDir := flag.String("rejected-dir", "", "Optional directory to store rejected server DER certs")
	sourceID := flag.String("source-id", "opcua-sim-1", "Configured industrial source ID")
	connectorID := flag.String("connector-id", "sensifai-opcua-go", "Signed connector ID")
	connectorVersion := flag.String("connector-version", "0.1.0", "Connector version")
	timeoutMs := flag.Uint("timeout-ms", 5000, "OPC UA connect/read timeout (ms)")
	maxNotifs := flag.Uint("max-notifications-per-publish", 1000, "OPC UA subscription MaxNotificationsPerPublish")
	flag.Parse()

	if *udsPath == "" {
		*udsPath = os.Getenv("SENSIFAI_CONNECTOR_UDS")
	}
	if *udsPath == "" {
		fmt.Fprintln(os.Stderr, "--uds <path> is required")
		os.Exit(2)
	}

	var trustedPaths []string
	for _, p := range strings.Split(*trustedCertDER, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			trustedPaths = append(trustedPaths, trimmed)
		}
	}

	session, err := NewOpcUaRoSession(OpcUaConfig{
		SourceID:             *sourceID,
		EndpointURL:          *opcuaURL,
		TrustedCertDERPaths:  trustedPaths,
		ClientCertPath:       *clientCert,
		ClientKeyPath:        *clientKey,
		RejectedDir:          *rejectedDir,
		RequestTimeout:       time.Duration(*timeoutMs) * time.Millisecond,
		MinPublishInterval:   50 * time.Millisecond,
		MaxNotificationsPerP: uint32(*maxNotifs),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "sensifai-opcua-go config error: %v\n", err)
		os.Exit(2)
	}
	defer session.Close(context.Background())

	exePath := os.Args[0]
	if _, statErr := os.Stat(exePath); statErr != nil {
		var exeErr error
		exePath, exeErr = os.Executable()
		if exeErr != nil {
			fmt.Fprintf(os.Stderr, "executable lookup failed: %v\n", exeErr)
			os.Exit(2)
		}
	}
	rawExe, err := os.ReadFile(exePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "self sha256 read failed: %v\n", err)
		os.Exit(2)
	}
	sum := sha256.Sum256(rawExe)

	_ = os.Remove(*udsPath)
	if err := os.MkdirAll(filepath.Dir(*udsPath), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir uds dir failed: %v\n", err)
		os.Exit(3)
	}
	lis, err := net.Listen("unix", *udsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unix listen failed: %v\n", err)
		os.Exit(3)
	}
	_ = os.Chmod(*udsPath, 0o600)

	srv := grpc.NewServer(grpc.MaxRecvMsgSize(4 * 1024 * 1024))
	connectorv1.RegisterIndustrialConnectorServer(srv, &OpcUaConnectorServer{
		connectorID: *connectorID,
		version:     *connectorVersion,
		selfSHA256:  hex.EncodeToString(sum[:]),
		sourceID:    *sourceID,
		session:     session,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		srv.GracefulStop()
	}()

	if err := srv.Serve(lis); err != nil {
		fmt.Fprintf(os.Stderr, "grpc serve failed: %v\n", err)
		os.Exit(4)
	}
}
