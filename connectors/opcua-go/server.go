package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/ua"
	connectorv1 "github.com/sensifai/industrial-mcp/connectors/opcua-go/gen/sensifai/connector/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const contractVersionV1 = "sensifai.connector.v1"

type OpcUaConnectorServer struct {
	connectorv1.UnimplementedIndustrialConnectorServer
	connectorID string
	version     string
	selfSHA256  string
	sourceID    string
	session     *OpcUaRoSession
}

func (s *OpcUaConnectorServer) Handshake(_ context.Context, req *connectorv1.HandshakeRequest) (*connectorv1.HandshakeResponse, error) {
	if req.ExpectedContractVersion != contractVersionV1 {
		return nil, status.Errorf(
			codes.FailedPrecondition,
			"contract version %q != %q",
			req.ExpectedContractVersion,
			contractVersionV1,
		)
	}
	return &connectorv1.HandshakeResponse{
		ConnectorId:      s.connectorID,
		ConnectorVersion: s.version,
		ProtocolFamily:   "opcua",
		Capabilities: &connectorv1.CapabilityFlags{
			SupportsBrowse:          true,
			SupportsSubscribe:       true,
			SupportsHistory:         true,
			SupportsAggregates:      false,
			SupportsAlarms:          false,
			SupportsTls:             true,
			SupportsMetadataUnits:   true,
			SupportsControlledWrite: false, // Hardcoded v1.x read-only lock.
		},
		SpdxLicense:     "MIT",
		ContractVersion: contractVersionV1,
		ManifestSha256:  s.selfSHA256,
	}, nil
}

func (s *OpcUaConnectorServer) HealthCheck(_ context.Context, _ *connectorv1.HealthCheckRequest) (*connectorv1.HealthCheckResponse, error) {
	healthy := s.session.healthy.Load()
	st := connectorv1.HealthCheckResponse_SERVING_STATUS_SERVING
	detail := "opcua read-only worker serving"
	if !healthy {
		st = connectorv1.HealthCheckResponse_SERVING_STATUS_DEGRADED
		if le := s.session.LastError(); le != "" {
			detail = le
		} else {
			detail = "awaiting first verified OPC UA connection"
		}
	}
	return &connectorv1.HealthCheckResponse{
		Status:              st,
		Detail:              detail,
		ActiveSubscriptions: uint64(s.session.activeSubs.Load()),
		ReconnectCount:      s.session.reconnectCount.Load(),
	}, nil
}

func (s *OpcUaConnectorServer) DiagnoseConnection(ctx context.Context, req *connectorv1.DiagnoseRequest) (*connectorv1.DiagnoseResponse, error) {
	if req.SourceId != s.sourceID {
		return nil, status.Errorf(codes.InvalidArgument, "source_id %q does not match %q", req.SourceId, s.sourceID)
	}
	ok, layer, detail, rtt := s.session.Diagnose(ctx)
	return &connectorv1.DiagnoseResponse{
		Ok:           ok,
		FailingLayer: layer,
		Detail:       detail,
		RttUs:        rtt,
	}, nil
}

func (s *OpcUaConnectorServer) Browse(ctx context.Context, req *connectorv1.BrowseRequest) (*connectorv1.BrowseResponse, error) {
	if req.SourceId != s.sourceID {
		return nil, status.Errorf(codes.InvalidArgument, "source_id %q does not match %q", req.SourceId, s.sourceID)
	}
	nodes, next, trunc, err := s.session.Browse(ctx, req.RootNodeId, req.PageSize, req.Cursor)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "OPC UA Browse failed: %v", err)
	}
	return &connectorv1.BrowseResponse{
		Nodes:      nodes,
		NextCursor: next,
		Truncated:  trunc,
	}, nil
}

func (s *OpcUaConnectorServer) DescribeNode(ctx context.Context, req *connectorv1.DescribeNodeRequest) (*connectorv1.DescribeNodeResponse, error) {
	if req.SourceId != s.sourceID {
		return nil, status.Errorf(codes.InvalidArgument, "source_id %q does not match %q", req.SourceId, s.sourceID)
	}
	rsp, err := s.session.DescribeNode(ctx, req.NodeId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "OPC UA DescribeNode failed: %v", err)
	}
	return rsp, nil
}

func (s *OpcUaConnectorServer) ReadBatch(ctx context.Context, req *connectorv1.ReadBatchRequest) (*connectorv1.ReadBatchResponse, error) {
	if req.SourceId != s.sourceID {
		return nil, status.Errorf(codes.InvalidArgument, "source_id %q does not match %q", req.SourceId, s.sourceID)
	}
	pts, err := s.session.ReadBatch(ctx, req.PointIds)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return &connectorv1.ReadBatchResponse{Points: pts}, nil
}

func (s *OpcUaConnectorServer) Subscribe(req *connectorv1.SubscribeRequest, stream connectorv1.IndustrialConnector_SubscribeServer) error {
	if req.SourceId != s.sourceID {
		return status.Errorf(codes.InvalidArgument, "source_id %q does not match %q", req.SourceId, s.sourceID)
	}
	if len(req.PointIds) == 0 || len(req.PointIds) > maxSubscribeNodes {
		return status.Errorf(codes.InvalidArgument, "point_ids count must be within 1..=%d", maxSubscribeNodes)
	}
	nodeIDs := make([]*ua.NodeID, len(req.PointIds))
	idByHandle := make(map[uint32]string, len(req.PointIds))
	for i, pid := range req.PointIds {
		nid, err := ua.ParseNodeID(pid)
		if err != nil {
			return status.Errorf(codes.InvalidArgument, "invalid OPC UA node_id %q: %v", pid, err)
		}
		nodeIDs[i] = nid
		idByHandle[uint32(i+1)] = pid
	}

	ctx := stream.Context()
	c, err := s.session.ensureConnected(ctx)
	if err != nil {
		return status.Errorf(codes.Unavailable, "OPC UA connection unavailable: %v", err)
	}

	pubMs := time.Duration(req.PublishingIntervalMs) * time.Millisecond
	if pubMs < s.session.cfg.MinPublishInterval {
		pubMs = s.session.cfg.MinPublishInterval
	}
	maxNotif := req.MaxNotificationsPerPublish
	if maxNotif == 0 || maxNotif > s.session.cfg.MaxNotificationsPerP {
		maxNotif = s.session.cfg.MaxNotificationsPerP
	}

	notifyCh := make(chan *opcua.PublishNotificationData, 128)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{
		Interval:                   pubMs,
		LifetimeCount:              60,
		MaxKeepAliveCount:          10,
		MaxNotificationsPerPublish: maxNotif,
	}, notifyCh)
	if err != nil {
		return status.Errorf(codes.Internal, "OPC UA Subscribe failed: %v", err)
	}
	defer func() {
		cancelCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = sub.Cancel(cancelCtx)
	}()

	reqs := make([]*ua.MonitoredItemCreateRequest, len(nodeIDs))
	for i, nid := range nodeIDs {
		reqs[i] = opcua.NewMonitoredItemCreateRequestWithDefaults(nid, ua.AttributeIDValue, uint32(i+1))
	}
	mresp, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, reqs...)
	if err != nil {
		return status.Errorf(codes.Internal, "OPC UA Monitor failed: %v", err)
	}
	for i, mr := range mresp.Results {
		if mr.StatusCode != ua.StatusOK {
			return status.Errorf(codes.InvalidArgument, "MonitoredItem[%d] rejected: 0x%08X", i, uint32(mr.StatusCode))
		}
	}

	s.session.activeSubs.Add(1)
	defer s.session.activeSubs.Add(-1)

	var seq uint64
	for {
		select {
		case <-ctx.Done():
			return nil
		case notif := <-notifyCh:
			if notif == nil {
				return status.Error(codes.Unavailable, "OPC UA subscription notification channel closed")
			}
			if notif.Error != nil {
				return status.Errorf(codes.Unavailable, "OPC UA subscription error: %v", notif.Error)
			}
			dc, ok := notif.Value.(*ua.DataChangeNotification)
			if !ok {
				continue
			}
			ingestNs := time.Now().UnixNano()
			pts := make([]*connectorv1.DataPoint, 0, len(dc.MonitoredItems))
			for _, mi := range dc.MonitoredItems {
				pid := idByHandle[mi.ClientHandle]
				if pid == "" {
					pid = fmt.Sprintf("handle:%d", mi.ClientHandle)
				}
				pts = append(pts, NormalizeOpcUaDataValue(pid, mi.Value, ingestNs))
			}
			if len(pts) > 0 {
				seq++
				if sendErr := stream.Send(&connectorv1.TelemetryBatch{
					SourceId:   s.sourceID,
					SequenceNo: seq,
					Points:     pts,
				}); sendErr != nil {
					return sendErr
				}
			}
		}
	}
}

func (s *OpcUaConnectorServer) QueryHistory(ctx context.Context, req *connectorv1.HistoryQueryRequest) (*connectorv1.HistoryQueryResponse, error) {
	if req.SourceId != s.sourceID {
		return nil, status.Errorf(codes.InvalidArgument, "source_id %q does not match %q", req.SourceId, s.sourceID)
	}
	pts, trunc, err := s.session.QueryHistory(ctx, req.PointIds, req.StartTsNs, req.EndTsNs, req.MaxPoints)
	if err != nil {
		if errors.Is(err, ErrHistoryUnsupported) {
			return nil, status.Error(codes.Unimplemented, err.Error())
		}
		return nil, status.Errorf(codes.FailedPrecondition, "OPC UA QueryHistory failed: %v", err)
	}
	return &connectorv1.HistoryQueryResponse{
		Points:    pts,
		Truncated: trunc,
	}, nil
}

func (s *OpcUaConnectorServer) QueryAlarms(_ context.Context, _ *connectorv1.AlarmQueryRequest) (*connectorv1.AlarmQueryResponse, error) {
	return nil, status.Error(codes.Unimplemented, "OPC UA A&C alarms deferred to alarm phase; v1.x read-only")
}
