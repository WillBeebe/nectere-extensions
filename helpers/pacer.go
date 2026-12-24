package helpers

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/nectere-extensions/helpers/internal/gatesw5"
	"github.com/WillBeebe/nectere/v2/exthelper"
)

const (
	defaultPacerMinConcurrency   = 1
	defaultPacerMaxConcurrency   = 64
	defaultPacerInitialLimit     = 4
	defaultPacerAdditiveStep     = 1
	defaultPacerDecreaseFactor   = 0.5
	defaultPacerSoftQuotaFloor   = 15.0
	defaultPacerHardQuotaFloor   = 5.0
	defaultPacerVerifierReserve  = 40.0
	defaultPacerSlowLatencyMs    = 5000
	defaultPacerErrorRateTrigger = 0.15
	defaultPacerCooldownSeconds  = 30
)

// QuotaBucketSample represents one quota bucket's remaining capacity and congestion state.
type QuotaBucketSample struct {
	BucketID     string  `json:"bucket_id"`
	Family       string  `json:"family,omitempty"`
	Unit         string  `json:"unit,omitempty"`
	RemainingPct float64 `json:"remaining_pct"`
	Congested    bool    `json:"congested,omitempty"`
	QueueDepth   int     `json:"queue_depth,omitempty"`
	VerifierOnly bool    `json:"verifier_only,omitempty"`
}

// PacerPolicy configures AIMD bounds and quota protection thresholds.
type PacerPolicy struct {
	MinConcurrency       int     `json:"min_concurrency,omitempty"`
	MaxConcurrency       int     `json:"max_concurrency,omitempty"`
	InitialConcurrency   int     `json:"initial_concurrency,omitempty"`
	AdditiveStep         int     `json:"additive_step,omitempty"`
	DecreaseFactor       float64 `json:"decrease_factor,omitempty"`
	SoftQuotaFloorPct    float64 `json:"soft_quota_floor_pct,omitempty"`
	HardQuotaFloorPct    float64 `json:"hard_quota_floor_pct,omitempty"`
	VerifierReservePct   float64 `json:"verifier_reserve_pct,omitempty"`
	SlowLatencyThreshold int64   `json:"slow_latency_threshold_ms,omitempty"`
	ErrorRateTrigger     float64 `json:"error_rate_trigger,omitempty"`
	CooldownSeconds      int     `json:"cooldown_seconds,omitempty"`
	CleanWindowsToExpand int     `json:"clean_windows_to_expand,omitempty"`
}

// PacerInput captures one telemetry/queue observation for deterministic AIMD pacing.
type PacerInput struct {
	SwarmID           string              `json:"swarm_id,omitempty"`
	ScopeKey          string              `json:"scope_key,omitempty"`
	NowUTC            string              `json:"now_utc,omitempty"`
	ReadyTasks        int                 `json:"ready_tasks"`
	ActiveWorkers     int                 `json:"active_workers"`
	WaitingWorkers    int                 `json:"waiting_workers"`
	QueuedSpawns      int                 `json:"queued_spawns"`
	RateLimit429Count int                 `json:"rate_limit_429_count"`
	TimeoutCount      int                 `json:"timeout_count"`
	ErrorRate         float64             `json:"error_rate"`
	P95LatencyMs      int64               `json:"p95_latency_ms"`
	QuotaBuckets      []QuotaBucketSample `json:"quota_buckets,omitempty"`
	Policy            PacerPolicy         `json:"policy,omitempty"`
	FetchFromSidecar  bool                `json:"fetch_from_sidecar,omitempty"`
	EmitAdvisory      bool                `json:"emit_advisory,omitempty"`
}

// PacerDecision is the deterministic AIMD pacing output.
type PacerDecision struct {
	ScopeKey                 string   `json:"scope_key"`
	Action                   string   `json:"action"`
	PreviousConcurrency      int      `json:"previous_concurrency"`
	RecommendedConcurrency   int      `json:"recommended_concurrency"`
	RecommendedDispatchBatch int      `json:"recommended_dispatch_batch"`
	BackoffMs                int64    `json:"backoff_ms"`
	PauseNonCritical         bool     `json:"pause_non_critical"`
	ProtectVerifierReserve   bool     `json:"protect_verifier_reserve"`
	ThrottledBuckets         []string `json:"throttled_buckets,omitempty"`
	CleanWindowStreak        int      `json:"clean_window_streak"`
	Reasons                  []string `json:"reasons"`
	AdvisoryPosted           bool     `json:"advisory_posted,omitempty"`
}

type pacerScopeState struct {
	limit, cleanStreak, consecutiveDrops int
	initialized                          bool
	cooldownUntilUnix                    int64
}

// PacerEngine implements the extension "throughput-pacer-daemon".
type PacerEngine struct {
	mu     sync.Mutex
	states map[string]*pacerScopeState
	now    func() time.Time
}

// NewPacerEngine creates a stateful deterministic AIMD pacer engine.
func NewPacerEngine() *PacerEngine {
	return &PacerEngine{states: make(map[string]*pacerScopeState), now: func() time.Time { return time.Now().UTC() }}
}

func (e *PacerEngine) Name() string { return "throughput-pacer-daemon" }
func (e *PacerEngine) Capabilities() []string {
	return []string{"aimd_concurrency", "quota_floor_guard", "verifier_reserve_guard", "backoff_schedule"}
}

func (e *PacerEngine) HandleTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) (exthelper.TurnResponse, error) {
	var in PacerInput
	if err := req.DecodePayload(&in); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "invalid pacer payload"}, fmt.Errorf("pacer: parse payload: %w", err)
	}
	now := e.now().UTC()
	if ts := strings.TrimSpace(in.NowUTC); ts != "" {
		parsed, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "invalid now_utc"}, fmt.Errorf("pacer: invalid now_utc: %w", err)
		}
		now = parsed.UTC()
	}
	swarmID := firstNonEmpty(in.SwarmID, req.SwarmID, auth.SwarmID)
	scopeKey := firstNonEmpty(in.ScopeKey, swarmID, "default")
	if in.FetchFromSidecar && client != nil && swarmID != "" {
		e.enrichFromSidecar(ctx, client, swarmID, &in)
	}
	dec, mcpCalls := e.evaluate(scopeKey, in, now), 0
	if in.EmitAdvisory && client != nil && swarmID != "" && (dec.Action == "decrease" || dec.Action == "pause") {
		kind := "finding"
		if dec.PauseNonCritical || dec.Action == "pause" {
			kind = "hazard"
		}
		_, err := client.CallMCP(ctx, "nex_blackboard_put", map[string]any{
			"swarm_id": swarmID, "kind": kind, "domain": "pacer", "notify_channel": "pacer",
			"title": fmt.Sprintf("AIMD pacer %s -> concurrency %d", dec.Action, dec.RecommendedConcurrency),
			"body":  strings.Join(dec.Reasons, "; "),
		})
		if err == nil {
			dec.AdvisoryPosted = true
			mcpCalls++
		}
	}
	return exthelper.TurnResponse{
		Action: dec.Action, Data: dec, MCPCalls: mcpCalls,
		Summary: fmt.Sprintf("pacer %s: concurrency %d -> %d (dispatch_batch=%d, backoff=%dms)", dec.Action, dec.PreviousConcurrency, dec.RecommendedConcurrency, dec.RecommendedDispatchBatch, dec.BackoffMs),
	}, nil
}

func (e *PacerEngine) evaluate(scopeKey string, in PacerInput, now time.Time) PacerDecision {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.states[scopeKey]
	var curRec gatesw5.PacerStateRec
	if st != nil {
		curRec = gatesw5.PacerStateRec{
			Limit:             int64(st.limit),
			CleanStreak:       int64(st.cleanStreak),
			ConsecutiveDrops:  int64(st.consecutiveDrops),
			CooldownUntilUnix: st.cooldownUntilUnix,
			Initialized:       st.initialized,
		}
	}

	overflow := len(in.QuotaBuckets) > 256
	bucketsIn := make([]gatesw5.QuotaBucketRec, 0, min(len(in.QuotaBuckets), 256))
	for i := 0; i < len(in.QuotaBuckets) && i < 256; i++ {
		b := in.QuotaBuckets[i]
		bTrim := strings.TrimSpace(b.BucketID)
		fTrim := strings.TrimSpace(b.Family)
		bVal, bEmpty, _, _ := gatesStrMeta(bTrim, 256)
		fVal, fEmpty, _, _ := gatesStrMeta(fTrim, 128)
		bucketsIn = append(bucketsIn, gatesw5.QuotaBucketRec{
			BucketId:     bVal,
			Family:       fVal,
			BucketEmpty:  bEmpty,
			FamilyEmpty:  fEmpty,
			RemainingPct: b.RemainingPct,
			Congested:    b.Congested,
			QueueDepth:   int64(i),
			VerifierOnly: b.VerifierOnly,
		})
	}
	stepOut, err := gatesw5.TryEvaluatePacerStep(gatesw5.PacerStepIn{
		NowUnix:           now.Unix(),
		ReadyTasks:        int64(in.ReadyTasks),
		ActiveWorkers:     int64(in.ActiveWorkers),
		QueuedSpawns:      int64(in.QueuedSpawns),
		RateLimit429Count: int64(in.RateLimit429Count),
		TimeoutCount:      int64(in.TimeoutCount),
		ErrorRate:         in.ErrorRate,
		P95LatencyMs:      in.P95LatencyMs,
		Policy:            toF5PacerPolicy(in.Policy),
		Buckets:           bucketsIn,
		BucketsOverflow:   overflow,
	}, curRec)
	if err != nil || !stepOut.Ok {
		prev := 0
		if st != nil {
			prev = st.limit
		}
		return PacerDecision{
			ScopeKey: scopeKey, Action: "hold", PreviousConcurrency: prev, RecommendedConcurrency: prev,
			Reasons: []string{fmt.Sprintf("pacer evaluation error: %v (%s)", err, stepOut.ErrCode)},
		}
	}

	if st == nil {
		st = &pacerScopeState{}
		e.states[scopeKey] = st
	}
	st.limit = int(stepOut.NextState.Limit)
	st.cleanStreak = int(stepOut.NextState.CleanStreak)
	st.consecutiveDrops = int(stepOut.NextState.ConsecutiveDrops)
	st.cooldownUntilUnix = stepOut.NextState.CooldownUntilUnix
	st.initialized = stepOut.NextState.Initialized

	bucketLabel := func(r gatesw5.PacerReasonRec) string {
		if r.I64A >= 0 && int(r.I64A) < len(in.QuotaBuckets) {
			b := in.QuotaBuckets[r.I64A]
			return firstNonEmpty(b.BucketID, b.Family, "bucket")
		}
		return r.Label
	}
	var throttledBuckets []string
	reasons := make([]string, 0, len(stepOut.Reasons))
	for _, r := range stepOut.Reasons {
		switch r.Kind {
		case "429":
			reasons = append(reasons, fmt.Sprintf("429_rate_limits=%d", r.I64A))
		case "timeouts":
			reasons = append(reasons, fmt.Sprintf("timeouts=%d", r.I64A))
		case "error_rate":
			reasons = append(reasons, fmt.Sprintf("error_rate=%.2f>=%.2f", r.F64A, r.F64B))
		case "p95_latency":
			reasons = append(reasons, fmt.Sprintf("p95_latency_ms=%d>%d", r.I64A, r.I64B))
		case "bucket_hard":
			id := bucketLabel(r)
			throttledBuckets = append(throttledBuckets, id)
			reasons = append(reasons, fmt.Sprintf("bucket %s remaining=%.1f%%<=hard_floor=%.1f%%", id, r.F64A, r.F64B))
		case "bucket_soft":
			id := bucketLabel(r)
			throttledBuckets = append(throttledBuckets, id)
			reasons = append(reasons, fmt.Sprintf("bucket %s soft_throttle remaining=%.1f%% congested=%v", id, r.F64A, r.Flag))
		case "bucket_reserve":
			reasons = append(reasons, fmt.Sprintf("bucket %s within verifier_reserve=%.1f%%", bucketLabel(r), r.F64B))
		case "cooldown":
			reasons = append(reasons, fmt.Sprintf("cooldown_active_remaining_s=%d", r.I64A))
		case "protect_reserve":
			reasons = append(reasons, "holding expansion to protect verifier quota reserve")
		case "clean_streak":
			reasons = append(reasons, fmt.Sprintf("clean_streak=%d<%d", r.I64A, r.I64B))
		case "no_pressure":
			reasons = append(reasons, "no backlog pressure")
		case "at_max":
			reasons = append(reasons, fmt.Sprintf("at_max_concurrency=%d", r.I64A))
		case "additive_increase":
			reasons = append(reasons, fmt.Sprintf("clean_window additive_increase +%d (backlog=%d)", r.I64A, r.I64B))
		}
	}
	return PacerDecision{
		ScopeKey:                 scopeKey,
		Action:                   stepOut.Action,
		PreviousConcurrency:      int(stepOut.PreviousConcurrency),
		RecommendedConcurrency:   int(stepOut.RecommendedConcurrency),
		RecommendedDispatchBatch: int(stepOut.RecommendedDispatchBatch),
		BackoffMs:                stepOut.BackoffMs,
		PauseNonCritical:         stepOut.PauseNonCritical,
		ProtectVerifierReserve:   stepOut.ProtectVerifierReserve,
		ThrottledBuckets:         throttledBuckets,
		CleanWindowStreak:        int(stepOut.CleanWindowStreak),
		Reasons:                  reasons,
	}
}

func (e *PacerEngine) enrichFromSidecar(ctx context.Context, client exthelper.SidecarClient, swarmID string, in *PacerInput) {
	var resp struct {
		Swarm struct {
			Tasks   map[string]struct{ Status string } `json:"tasks"`
			Members map[string]struct{ State string }  `json:"members"`
		} `json:"swarm"`
		ReadyTasks []string `json:"ready_tasks"`
	}
	if err := client.GetJSON(ctx, "/api/swarms/"+url.PathEscape(swarmID), &resp); err != nil {
		return
	}
	if in.ReadyTasks == 0 {
		in.ReadyTasks = len(resp.ReadyTasks)
		if in.ReadyTasks == 0 {
			for _, t := range resp.Swarm.Tasks {
				if strings.EqualFold(t.Status, "unclaimed") {
					in.ReadyTasks++
				}
			}
		}
	}
	if in.ActiveWorkers == 0 && in.WaitingWorkers == 0 {
		for _, m := range resp.Swarm.Members {
			if m.State == "working" {
				in.ActiveWorkers++
			} else if m.State == "waiting" {
				in.WaitingWorkers++
			}
		}
	}
}

func toF5PacerPolicy(p PacerPolicy) gatesw5.PacerPolicyRec {
	return gatesw5.PacerPolicyRec{
		MinConcurrency:         int64(p.MinConcurrency),
		MaxConcurrency:         int64(p.MaxConcurrency),
		InitialConcurrency:     int64(p.InitialConcurrency),
		AdditiveStep:           int64(p.AdditiveStep),
		DecreaseFactor:         p.DecreaseFactor,
		SoftQuotaFloorPct:      p.SoftQuotaFloorPct,
		HardQuotaFloorPct:      p.HardQuotaFloorPct,
		VerifierReservePct:     p.VerifierReservePct,
		SlowLatencyThresholdMs: p.SlowLatencyThreshold,
		ErrorRateTrigger:       p.ErrorRateTrigger,
		CooldownSeconds:        int64(p.CooldownSeconds),
		CleanWindowsToExpand:   int64(p.CleanWindowsToExpand),
	}
}

func normalizePacerPolicy(p PacerPolicy) PacerPolicy {
	out, err := gatesw5.TryNormalizePacerPolicy(toF5PacerPolicy(p))
	if err != nil {
		return p
	}
	return PacerPolicy{
		MinConcurrency:       int(out.MinConcurrency),
		MaxConcurrency:       int(out.MaxConcurrency),
		InitialConcurrency:   int(out.InitialConcurrency),
		AdditiveStep:         int(out.AdditiveStep),
		DecreaseFactor:       out.DecreaseFactor,
		SoftQuotaFloorPct:    out.SoftQuotaFloorPct,
		HardQuotaFloorPct:    out.HardQuotaFloorPct,
		VerifierReservePct:   out.VerifierReservePct,
		SlowLatencyThreshold: out.SlowLatencyThresholdMs,
		ErrorRateTrigger:     out.ErrorRateTrigger,
		CooldownSeconds:      int(out.CooldownSeconds),
		CleanWindowsToExpand: int(out.CleanWindowsToExpand),
	}
}
