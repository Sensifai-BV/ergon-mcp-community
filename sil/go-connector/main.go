package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	connectorv1 "github.com/sensifai/industrial-mcp-sil/go-connector/gen/sensifai/connector/v1"
	"google.golang.org/grpc"
)

type goConnectorServer struct {
	connectorv1.UnimplementedIndustrialConnectorServer
	connectorID string
	version     string
	selfSHA256  string
}

func (s *goConnectorServer) Handshake(_ context.Context, _ *connectorv1.HandshakeRequest) (*connectorv1.HandshakeResponse, error) {
	return &connectorv1.HandshakeResponse{
		ConnectorId:      s.connectorID,
		ConnectorVersion: s.version,
		ProtocolFamily:   "go-polyglot-sil",
		Capabilities: &connectorv1.CapabilityFlags{
			SupportsBrowse:          true,
			SupportsSubscribe:       false,
			SupportsHistory:         false,
			SupportsAggregates:      false,
			SupportsAlarms:          false,
			SupportsTls:             true,
			SupportsMetadataUnits:   true,
			SupportsControlledWrite: false,
		},
		SpdxLicense:     "Apache-2.0",
		ContractVersion: "sensifai.connector.v1",
		ManifestSha256:  s.selfSHA256,
	}, nil
}

func (s *goConnectorServer) HealthCheck(_ context.Context, _ *connectorv1.HealthCheckRequest) (*connectorv1.HealthCheckResponse, error) {
	return &connectorv1.HealthCheckResponse{
		Status: connectorv1.HealthCheckResponse_SERVING_STATUS_SERVING,
		Detail: "go polyglot serving",
	}, nil
}

func (s *goConnectorServer) DiagnoseConnection(_ context.Context, req *connectorv1.DiagnoseRequest) (*connectorv1.DiagnoseResponse, error) {
	return &connectorv1.DiagnoseResponse{
		Ok:     true,
		Detail: fmt.Sprintf("go-polyglot verified for source=%s", req.SourceId),
		RttUs:  5,
	}, nil
}

func (s *goConnectorServer) ReadBatch(_ context.Context, req *connectorv1.ReadBatchRequest) (*connectorv1.ReadBatchResponse, error) {
	now := time.Now().UnixNano()
	pts := make([]*connectorv1.DataPoint, 0, len(req.PointIds))
	for i, pid := range req.PointIds {
		pts = append(pts, &connectorv1.DataPoint{
			PointId:            pid,
			SourceTimestampNs:  now,
			IngestTimestampNs:  now + 1000,
			HasSourceTimestamp: true,
			ClockOrigin:        connectorv1.ClockOrigin_CLOCK_ORIGIN_PROTOCOL_SOURCE,
			Value:              &connectorv1.DataPoint_Float64Val{Float64Val: 100.0 + float64(i)},
			Quality: &connectorv1.DataQuality{
				Status:             connectorv1.DataQuality_STATUS_GOOD,
				ProtocolStatusCode: 0,
			},
			EngineeringUnit: "rpm",
		})
	}
	return &connectorv1.ReadBatchResponse{Points: pts}, nil
}

func main() {
	udsPath := flag.String("uds", "", "Unix domain socket path")
	connectorID := flag.String("connector-id", "sil-go-polyglot", "Connector ID")
	connectorVersion := flag.String("connector-version", "0.1.0", "Connector version")
	flag.Parse()

	if *udsPath == "" {
		*udsPath = os.Getenv("SENSIFAI_CONNECTOR_UDS")
	}
	exePath := os.Args[0]
	if _, statErr := os.Stat(exePath); statErr != nil {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "executable lookup failed: %v\n", err)
			os.Exit(2)
		}
	}
	raw, err := os.ReadFile(exePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read self failed: %v\n", err)
		os.Exit(2)
	}
	sum := sha256.Sum256(raw)

	_ = os.Remove(*udsPath)
	_ = os.MkdirAll(filepath.Dir(*udsPath), 0o700)
	lis, err := net.Listen("unix", *udsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unix listen failed: %v\n", err)
		os.Exit(3)
	}
	_ = os.Chmod(*udsPath, 0o600)

	srv := grpc.NewServer()
	connectorv1.RegisterIndustrialConnectorServer(srv, &goConnectorServer{
		connectorID: *connectorID,
		version:     *connectorVersion,
		selfSHA256:  hex.EncodeToString(sum[:]),
	})
	if err := srv.Serve(lis); err != nil {
		fmt.Fprintf(os.Stderr, "grpc serve failed: %v\n", err)
		os.Exit(4)
	}
}
