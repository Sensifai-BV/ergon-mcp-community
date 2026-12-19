package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/ua"
	connectorv1 "github.com/sensifai/industrial-mcp/connectors/opcua-go/gen/sensifai/connector/v1"
)

const (
	maxReadBatchNodes     = 256
	maxSubscribeNodes     = 256
	maxBrowsePageSize     = 500
	maxHistoryPointsLimit = 1000
)

type OpcUaConfig struct {
	SourceID             string
	EndpointURL          string
	TrustedCertDERPaths  []string
	ClientCertPath       string
	ClientKeyPath        string
	RejectedDir          string
	ApplicationURI       string
	RequestTimeout       time.Duration
	MinPublishInterval   time.Duration
	MaxNotificationsPerP uint32
}

type OpcUaRoSession struct {
	cfg            OpcUaConfig
	trustedDERs    [][]byte
	ephemeralDir   string
	clientCertPath string
	clientKeyPath  string

	mu             sync.Mutex
	client         *opcua.Client
	reconnectCount atomic.Uint64
	healthy        atomic.Bool
	activeSubs     atomic.Int64
	lastErrMu      sync.Mutex
	lastErr        string
}

func NewOpcUaRoSession(cfg OpcUaConfig) (*OpcUaRoSession, error) {
	if cfg.SourceID == "" || cfg.EndpointURL == "" {
		return nil, errors.New("SourceID and EndpointURL are required")
	}
	u, err := url.Parse(cfg.EndpointURL)
	if err != nil || u.Scheme != "opc.tcp" || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid opc.tcp endpoint URL %q", cfg.EndpointURL)
	}
	if len(cfg.TrustedCertDERPaths) == 0 {
		return nil, errors.New("fail-closed: at least one --trusted-cert-der file must be pinned")
	}
	var ders [][]byte
	for _, p := range cfg.TrustedCertDERPaths {
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return nil, fmt.Errorf("failed reading trusted DER cert %q: %w", p, readErr)
		}
		if len(raw) == 0 {
			return nil, fmt.Errorf("trusted DER cert %q is empty", p)
		}
		ders = append(ders, raw)
	}

	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 5 * time.Second
	}
	if cfg.MinPublishInterval < 50*time.Millisecond {
		cfg.MinPublishInterval = 100 * time.Millisecond
	}
	if cfg.MaxNotificationsPerP == 0 {
		cfg.MaxNotificationsPerP = 1000
	}
	if cfg.ApplicationURI == "" {
		cfg.ApplicationURI = "urn:Sensifai:IndustrialMcp:OpcUaGo"
	}

	certPath := cfg.ClientCertPath
	keyPath := cfg.ClientKeyPath
	ephDir := ""
	if certPath == "" || keyPath == "" {
		var tmpErr error
		ephDir, tmpErr = os.MkdirTemp("", "sensifai-opcua-pki-*")
		if tmpErr != nil {
			return nil, fmt.Errorf("failed creating client PKI temp dir: %w", tmpErr)
		}
		certPath, keyPath, tmpErr = GenerateEphemeralClientCert(ephDir, cfg.ApplicationURI)
		if tmpErr != nil {
			_ = os.RemoveAll(ephDir)
			return nil, fmt.Errorf("failed generating ephemeral client cert: %w", tmpErr)
		}
	}

	return &OpcUaRoSession{
		cfg:            cfg,
		trustedDERs:    ders,
		ephemeralDir:   ephDir,
		clientCertPath: certPath,
		clientKeyPath:  keyPath,
	}, nil
}

func (s *OpcUaRoSession) Close(ctx context.Context) {
	s.mu.Lock()
	c := s.client
	s.client = nil
	s.mu.Unlock()
	if c != nil {
		_ = c.Close(ctx)
	}
	if s.ephemeralDir != "" {
		_ = os.RemoveAll(s.ephemeralDir)
	}
}

func (s *OpcUaRoSession) setError(err error) {
	s.healthy.Store(false)
	s.lastErrMu.Lock()
	if err != nil {
		s.lastErr = SanitizeIndustrialText(err.Error())
	}
	s.lastErrMu.Unlock()
}

func (s *OpcUaRoSession) clearError() {
	s.healthy.Store(true)
	s.lastErrMu.Lock()
	s.lastErr = ""
	s.lastErrMu.Unlock()
}

func (s *OpcUaRoSession) LastError() string {
	s.lastErrMu.Lock()
	defer s.lastErrMu.Unlock()
	return s.lastErr
}

func (s *OpcUaRoSession) ensureConnected(ctx context.Context) (*opcua.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.client != nil && s.client.State() == opcua.Connected {
		return s.client, nil
	}
	if s.client != nil {
		_ = s.client.Close(ctx)
		s.client = nil
	}

	cctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
	defer cancel()

	endpoints, err := opcua.GetEndpoints(cctx, s.cfg.EndpointURL)
	if err != nil {
		s.setError(fmt.Errorf("OPC UA GetEndpoints failed: %w", err))
		return nil, err
	}
	ep, err := opcua.SelectEndpoint(endpoints, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	if err != nil || ep == nil {
		if err == nil {
			err = errors.New("Basic256Sha256 SignAndEncrypt endpoint unavailable")
		}
		s.setError(err)
		return nil, err
	}

	u, _ := url.Parse(s.cfg.EndpointURL)
	if err := ValidateServerCertificate(ep, u.Hostname(), s.trustedDERs, s.cfg.RejectedDir); err != nil {
		s.setError(err)
		return nil, err
	}
	ep.EndpointURL = s.cfg.EndpointURL

	opts := []opcua.Option{
		opcua.SecurityPolicy(ua.SecurityPolicyURIBasic256Sha256),
		opcua.SecurityMode(ua.MessageSecurityModeSignAndEncrypt),
		opcua.CertificateFile(s.clientCertPath),
		opcua.PrivateKeyFile(s.clientKeyPath),
		opcua.AuthAnonymous(),
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.RemoteCertificate(ep.ServerCertificate),
		opcua.MaxMessageSize(16 * 1024 * 1024),
		opcua.MaxChunkCount(64),
		opcua.RequestTimeout(s.cfg.RequestTimeout),
		opcua.AutoReconnect(false),
	}
	c, err := opcua.NewClient(ep.EndpointURL, opts...)
	if err != nil {
		s.setError(err)
		return nil, err
	}
	if err := c.Connect(cctx); err != nil {
		_ = c.Close(cctx)
		s.setError(err)
		return nil, err
	}

	s.reconnectCount.Add(1)
	s.client = c
	s.clearError()
	return c, nil
}

func (s *OpcUaRoSession) resetConnection(ctx context.Context) {
	s.mu.Lock()
	c := s.client
	s.client = nil
	s.mu.Unlock()
	if c != nil {
		_ = c.Close(ctx)
	}
	s.healthy.Store(false)
}

func (s *OpcUaRoSession) Diagnose(ctx context.Context) (bool, string, string, int64) {
	t0 := time.Now()
	c, err := s.ensureConnected(ctx)
	if err != nil {
		return false, "opcua_tls", SanitizeIndustrialText(err.Error()), time.Since(t0).Microseconds()
	}

	req := &ua.ReadRequest{
		MaxAge:             0,
		TimestampsToReturn: ua.TimestampsToReturnBoth,
		NodesToRead: []*ua.ReadValueID{
			{NodeID: ua.NewNumericNodeID(0, id.Server_ServerStatus_State), AttributeID: ua.AttributeIDValue},
		},
	}
	resp, err := c.Read(ctx, req)
	rtt := time.Since(t0).Microseconds()
	if err != nil || len(resp.Results) == 0 {
		s.resetConnection(ctx)
		msg := "OPC UA diagnostic read returned empty response"
		if err != nil {
			msg = err.Error()
		}
		s.setError(errors.New(msg))
		return false, "opcua_read", SanitizeIndustrialText(msg), rtt
	}
	if resp.Results[0].Status != ua.StatusOK {
		return false, "opcua_status", fmt.Sprintf("ServerStatus_State returned 0x%08X", uint32(resp.Results[0].Status)), rtt
	}
	s.clearError()
	return true, "", "OPC UA Basic256Sha256 SignAndEncrypt verified (RO)", rtt
}

func (s *OpcUaRoSession) Browse(
	ctx context.Context,
	rootNodeID string,
	pageSize uint32,
	cursor string,
) ([]*connectorv1.NodeDescriptor, string, bool, error) {
	c, err := s.ensureConnected(ctx)
	if err != nil {
		return nil, "", false, err
	}
	if pageSize == 0 || pageSize > maxBrowsePageSize {
		pageSize = 100
	}

	var results []*ua.BrowseResult
	if cursor != "" {
		cp, decErr := base64.StdEncoding.DecodeString(cursor)
		if decErr != nil || len(cp) == 0 {
			return nil, "", false, errors.New("invalid browse continuation cursor")
		}
		resp, bErr := c.BrowseNext(ctx, &ua.BrowseNextRequest{
			ReleaseContinuationPoints: false,
			ContinuationPoints:        [][]byte{cp},
		})
		if bErr != nil {
			s.resetConnection(ctx)
			return nil, "", false, bErr
		}
		results = resp.Results
	} else {
		rootID := ua.NewNumericNodeID(0, id.ObjectsFolder)
		if rootNodeID != "" {
			parsed, pErr := ua.ParseNodeID(rootNodeID)
			if pErr != nil {
				return nil, "", false, fmt.Errorf("invalid root_node_id %q: %w", rootNodeID, pErr)
			}
			rootID = parsed
		}
		resp, bErr := c.Browse(ctx, &ua.BrowseRequest{
			RequestedMaxReferencesPerNode: pageSize,
			NodesToBrowse: []*ua.BrowseDescription{
				{
					NodeID:          rootID,
					BrowseDirection: ua.BrowseDirectionForward,
					ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences),
					IncludeSubtypes: true,
					NodeClassMask:   uint32(ua.NodeClassObject | ua.NodeClassVariable | ua.NodeClassView),
					ResultMask:      uint32(ua.BrowseResultMaskAll),
				},
			},
		})
		if bErr != nil {
			s.resetConnection(ctx)
			return nil, "", false, bErr
		}
		results = resp.Results
	}

	var out []*connectorv1.NodeDescriptor
	var nextCursor string
	truncated := false
	for _, r := range results {
		if len(r.ContinuationPoint) > 0 {
			nextCursor = base64.StdEncoding.EncodeToString(r.ContinuationPoint)
			truncated = true
		}
		for _, ref := range r.References {
			if ref.NodeID == nil || ref.NodeID.NodeID == nil {
				continue
			}
			disp := ""
			if ref.DisplayName != nil {
				disp = SanitizeIndustrialText(ref.DisplayName.Text)
			} else if ref.BrowseName != nil {
				disp = SanitizeIndustrialText(ref.BrowseName.Name)
			}
			out = append(out, &connectorv1.NodeDescriptor{
				NodeId:          SanitizeIndustrialText(ref.NodeID.NodeID.String()),
				DisplayName:     disp,
				DataType:        SanitizeIndustrialText(ref.NodeClass.String()),
				EngineeringUnit: "",
				Readable:        ref.NodeClass == ua.NodeClassVariable,
			})
		}
	}
	return out, nextCursor, truncated, nil
}

func (s *OpcUaRoSession) DescribeNode(ctx context.Context, rawNodeID string) (*connectorv1.DescribeNodeResponse, error) {
	nodeID, err := ua.ParseNodeID(rawNodeID)
	if err != nil {
		return nil, fmt.Errorf("invalid node_id %q: %w", rawNodeID, err)
	}
	c, err := s.ensureConnected(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := c.Read(ctx, &ua.ReadRequest{
		TimestampsToReturn: ua.TimestampsToReturnNeither,
		NodesToRead: []*ua.ReadValueID{
			{NodeID: nodeID, AttributeID: ua.AttributeIDDisplayName},
			{NodeID: nodeID, AttributeID: ua.AttributeIDDescription},
			{NodeID: nodeID, AttributeID: ua.AttributeIDAccessLevel},
			{NodeID: nodeID, AttributeID: ua.AttributeIDDataType},
		},
	})
	if err != nil {
		s.resetConnection(ctx)
		return nil, err
	}
	if len(resp.Results) < 4 {
		return nil, errors.New("incomplete DescribeNode attributes from OPC UA server")
	}
	disp := rawNodeID
	if resp.Results[0].Status == ua.StatusOK && resp.Results[0].Value != nil {
		if lt, ok := resp.Results[0].Value.Value().(*ua.LocalizedText); ok && lt != nil {
			disp = SanitizeIndustrialText(lt.Text)
		}
	}
	desc := ""
	if resp.Results[1].Status == ua.StatusOK && resp.Results[1].Value != nil {
		if lt, ok := resp.Results[1].Value.Value().(*ua.LocalizedText); ok && lt != nil {
			desc = SanitizeIndustrialText(lt.Text)
		}
	}
	readable := true
	if resp.Results[2].Status == ua.StatusOK && resp.Results[2].Value != nil {
		if al, ok := resp.Results[2].Value.Value().(uint8); ok {
			readable = (al & 0x01) != 0
		}
	}
	dt := "Variant"
	if resp.Results[3].Status == ua.StatusOK && resp.Results[3].Value != nil {
		if dtID, ok := resp.Results[3].Value.Value().(*ua.NodeID); ok && dtID != nil {
			dt = SanitizeIndustrialText(dtID.String())
		}
	}
	return &connectorv1.DescribeNodeResponse{
		Node: &connectorv1.NodeDescriptor{
			NodeId:      SanitizeIndustrialText(nodeID.String()),
			DisplayName: disp,
			DataType:    dt,
			Readable:    readable,
		},
		Description:      desc,
		CompanionSpecUri: "http://opcfoundation.org/UA/",
	}, nil
}

func (s *OpcUaRoSession) ReadBatch(ctx context.Context, pointIDs []string) ([]*connectorv1.DataPoint, error) {
	if len(pointIDs) == 0 || len(pointIDs) > maxReadBatchNodes {
		return nil, fmt.Errorf("point_ids count must be within 1..=%d", maxReadBatchNodes)
	}
	nodeIDs := make([]*ua.NodeID, len(pointIDs))
	readIDs := make([]*ua.ReadValueID, len(pointIDs))
	for i, pid := range pointIDs {
		nid, err := ua.ParseNodeID(pid)
		if err != nil {
			return nil, fmt.Errorf("invalid OPC UA node_id %q: %w", pid, err)
		}
		nodeIDs[i] = nid
		readIDs[i] = &ua.ReadValueID{
			NodeID:      nid,
			AttributeID: ua.AttributeIDValue,
		}
	}

	ingestNs := time.Now().UnixNano()
	c, err := s.ensureConnected(ctx)
	if err != nil {
		out := make([]*connectorv1.DataPoint, len(pointIDs))
		for i, pid := range pointIDs {
			out[i] = commFailurePoint(pid, ingestNs, err.Error())
		}
		return out, nil
	}

	resp, err := c.Read(ctx, &ua.ReadRequest{
		MaxAge:             0,
		TimestampsToReturn: ua.TimestampsToReturnBoth,
		NodesToRead:        readIDs,
	})
	if err != nil {
		s.resetConnection(ctx)
		s.setError(err)
		out := make([]*connectorv1.DataPoint, len(pointIDs))
		for i, pid := range pointIDs {
			out[i] = commFailurePoint(pid, ingestNs, err.Error())
		}
		return out, nil
	}

	s.clearError()
	out := make([]*connectorv1.DataPoint, len(pointIDs))
	for i, pid := range pointIDs {
		if i >= len(resp.Results) {
			out[i] = commFailurePoint(pid, ingestNs, "missing DataValue in OPC UA ReadResponse")
			continue
		}
		out[i] = NormalizeOpcUaDataValue(pid, resp.Results[i], ingestNs)
	}
	return out, nil
}

func (s *OpcUaRoSession) QueryHistory(
	ctx context.Context,
	pointIDs []string,
	startNs, endNs int64,
	maxPoints uint32,
) ([]*connectorv1.DataPoint, bool, error) {
	if len(pointIDs) == 0 || len(pointIDs) > 64 {
		return nil, false, errors.New("history point_ids count must be within 1..=64")
	}
	if maxPoints == 0 || maxPoints > maxHistoryPointsLimit {
		maxPoints = maxHistoryPointsLimit
	}
	c, err := s.ensureConnected(ctx)
	if err != nil {
		return nil, false, err
	}

	var nodes []*ua.HistoryReadValueID
	for _, pid := range pointIDs {
		nid, err := ua.ParseNodeID(pid)
		if err != nil {
			return nil, false, fmt.Errorf("invalid OPC UA node_id %q: %w", pid, err)
		}
		nodes = append(nodes, &ua.HistoryReadValueID{NodeID: nid})
	}

	details := &ua.ReadRawModifiedDetails{
		IsReadModified:   false,
		StartTime:        time.Unix(0, startNs).UTC(),
		EndTime:          time.Unix(0, endNs).UTC(),
		NumValuesPerNode: maxPoints,
		ReturnBounds:     false,
	}
	resp, err := c.HistoryReadRawModified(ctx, nodes, details)
	if err != nil {
		s.resetConnection(ctx)
		return nil, false, err
	}

	ingestNs := time.Now().UnixNano()
	var points []*connectorv1.DataPoint
	truncated := false
	for i, res := range resp.Results {
		if res.StatusCode == ua.StatusBadHistoryOperationUnsupported ||
			res.StatusCode == ua.StatusBadNotSupported {
			return nil, false, ErrHistoryUnsupported
		}
		if len(res.ContinuationPoint) > 0 {
			truncated = true
		}
		if res.HistoryData == nil {
			continue
		}
		hd, ok := res.HistoryData.Value.(*ua.HistoryData)
		if !ok || hd == nil {
			continue
		}
		pid := pointIDs[i]
		for _, dv := range hd.DataValues {
			points = append(points, NormalizeOpcUaDataValue(pid, dv, ingestNs))
		}
	}
	return points, truncated, nil
}

var ErrHistoryUnsupported = errors.New("OPC UA server does not support HistoryRead on target node")

func commFailurePoint(pointID string, ingestNs int64, detail string) *connectorv1.DataPoint {
	return &connectorv1.DataPoint{
		PointId:            pointID,
		SourceTimestampNs:  ingestNs,
		IngestTimestampNs:  ingestNs,
		HasSourceTimestamp: false,
		ClockOrigin:        connectorv1.ClockOrigin_CLOCK_ORIGIN_GATEWAY_INGEST_FALLBACK,
		Value:              nil,
		Quality: &connectorv1.DataQuality{
			Status:             connectorv1.DataQuality_STATUS_BAD_COMM,
			ProtocolStatusCode: 0x8002_0000,
			Detail:             SanitizeIndustrialText(detail),
		},
	}
}

// NormalizeOpcUaDataValue preserves OPC UA quality bits, timestamps, and unit metadata
// while stripping values on bad quality and blocking NaN/Inf and Trojan Source controls.
func NormalizeOpcUaDataValue(pointID string, dv *ua.DataValue, ingestNs int64) *connectorv1.DataPoint {
	if dv == nil {
		return commFailurePoint(pointID, ingestNs, "nil OPC UA DataValue")
	}

	srcNs := ingestNs
	hasSrc := false
	origin := connectorv1.ClockOrigin_CLOCK_ORIGIN_GATEWAY_INGEST_FALLBACK
	if !dv.SourceTimestamp.IsZero() {
		srcNs = dv.SourceTimestamp.UnixNano()
		hasSrc = true
		origin = connectorv1.ClockOrigin_CLOCK_ORIGIN_PROTOCOL_SOURCE
	} else if !dv.ServerTimestamp.IsZero() {
		srcNs = dv.ServerTimestamp.UnixNano()
		hasSrc = true
		origin = connectorv1.ClockOrigin_CLOCK_ORIGIN_PROTOCOL_SOURCE
	}

	code := uint32(dv.Status)
	sev := code & 0xC000_0000
	var qStatus connectorv1.DataQuality_Status
	detail := ""
	usable := false

	switch {
	case sev == 0x0000_0000:
		qStatus = connectorv1.DataQuality_STATUS_GOOD
		usable = true
	case sev == 0x4000_0000:
		qStatus = connectorv1.DataQuality_STATUS_UNCERTAIN
		detail = fmt.Sprintf("OPC UA uncertain status 0x%08X", code)
		usable = true
	case dv.Status == ua.StatusBadNodeIDUnknown || dv.Status == ua.StatusBadAttributeIDInvalid:
		qStatus = connectorv1.DataQuality_STATUS_BAD_CONFIG
		detail = fmt.Sprintf("OPC UA bad config status 0x%08X", code)
	default:
		qStatus = connectorv1.DataQuality_STATUS_BAD_DATA
		detail = fmt.Sprintf("OPC UA bad status 0x%08X", code)
	}

	dp := &connectorv1.DataPoint{
		PointId:            pointID,
		SourceTimestampNs:  srcNs,
		IngestTimestampNs:  ingestNs,
		HasSourceTimestamp: hasSrc,
		ClockOrigin:        origin,
		Quality: &connectorv1.DataQuality{
			Status:             qStatus,
			ProtocolStatusCode: code,
			Detail:             detail,
		},
	}

	if !usable || dv.Value == nil {
		return dp
	}

	switch val := dv.Value.Value().(type) {
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			dp.Quality.Status = connectorv1.DataQuality_STATUS_BAD_DATA
			dp.Quality.Detail = "non-finite float64 rejected"
			return dp
		}
		dp.Value = &connectorv1.DataPoint_Float64Val{Float64Val: val}
	case float32:
		f64 := float64(val)
		if math.IsNaN(f64) || math.IsInf(f64, 0) {
			dp.Quality.Status = connectorv1.DataQuality_STATUS_BAD_DATA
			dp.Quality.Detail = "non-finite float32 rejected"
			return dp
		}
		dp.Value = &connectorv1.DataPoint_Float64Val{Float64Val: f64}
	case int8:
		dp.Value = &connectorv1.DataPoint_Int64Val{Int64Val: int64(val)}
	case int16:
		dp.Value = &connectorv1.DataPoint_Int64Val{Int64Val: int64(val)}
	case int32:
		dp.Value = &connectorv1.DataPoint_Int64Val{Int64Val: int64(val)}
	case int64:
		dp.Value = &connectorv1.DataPoint_Int64Val{Int64Val: val}
	case uint8:
		dp.Value = &connectorv1.DataPoint_Int64Val{Int64Val: int64(val)}
	case uint16:
		dp.Value = &connectorv1.DataPoint_Int64Val{Int64Val: int64(val)}
	case uint32:
		dp.Value = &connectorv1.DataPoint_Int64Val{Int64Val: int64(val)}
	case uint64:
		if val <= math.MaxInt64 {
			dp.Value = &connectorv1.DataPoint_Int64Val{Int64Val: int64(val)}
		} else {
			dp.Value = &connectorv1.DataPoint_Float64Val{Float64Val: float64(val)}
		}
	case bool:
		dp.Value = &connectorv1.DataPoint_BoolVal{BoolVal: val}
	case string:
		dp.Value = &connectorv1.DataPoint_StringVal{StringVal: SanitizeIndustrialText(val)}
	case *ua.LocalizedText:
		if val != nil {
			dp.Value = &connectorv1.DataPoint_StringVal{StringVal: SanitizeIndustrialText(val.Text)}
		} else {
			dp.Quality.Status = connectorv1.DataQuality_STATUS_BAD_DATA
		}
	default:
		dp.Quality.Status = connectorv1.DataQuality_STATUS_BAD_TYPE
		dp.Quality.Detail = fmt.Sprintf("unsupported OPC UA variant %T", val)
	}
	return dp
}
