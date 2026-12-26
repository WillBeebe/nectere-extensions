package helpers

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/nectere-extensions/helpers/internal/gatesw5"
	"github.com/WillBeebe/nectere/sdk/exthelper"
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
	for i := 0; i < len(in.QuotaBuckets) && i < 256 && !overflow; i++ {
		b := in.QuotaBuckets[i]
		bTrim := strings.TrimSpace(b.BucketID)
		fTrim := strings.TrimSpace(b.Family)
		bVal, bEmpty, bTL, bU8 := gatesStrMeta(bTrim, 256)
		fVal, fEmpty, fTL, fU8 := gatesStrMeta(fTrim, 128)
		if bTL || !bU8 || (bEmpty && (fTL || !fU8)) {
			overflow = true
			break
		}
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
		ErrorRateIsNan:    math.IsNaN(in.ErrorRate),
		P95LatencyMs:      in.P95LatencyMs,
		Policy:            toF5PacerPolicy(in.Policy),
		Buckets:           bucketsIn,
		BucketsOverflow:   overflow,
	}, curRec)
	if err != nil || !stepOut.Ok {
		return e.evaluateFallback(scopeKey, in, now)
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
		return normalizePacerPolicyFallback(p)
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

func pacerPosOrFinite(v, def float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return def
	}
	return v
}

func normalizePacerPolicyFallback(p PacerPolicy) PacerPolicy {
	p.MinConcurrency = posOr(p.MinConcurrency, defaultPacerMinConcurrency)
	p.MaxConcurrency = max(posOr(p.MaxConcurrency, defaultPacerMaxConcurrency), p.MinConcurrency)
	p.InitialConcurrency = posOr(p.InitialConcurrency, defaultPacerInitialLimit)
	p.AdditiveStep = posOr(p.AdditiveStep, defaultPacerAdditiveStep)
	if math.IsNaN(p.DecreaseFactor) || math.IsInf(p.DecreaseFactor, 0) || p.DecreaseFactor <= 0 || p.DecreaseFactor >= 1 {
		p.DecreaseFactor = defaultPacerDecreaseFactor
	}
	p.SoftQuotaFloorPct = pacerPosOrFinite(p.SoftQuotaFloorPct, defaultPacerSoftQuotaFloor)
	p.HardQuotaFloorPct = pacerPosOrFinite(p.HardQuotaFloorPct, defaultPacerHardQuotaFloor)
	if p.HardQuotaFloorPct >= p.SoftQuotaFloorPct {
		p.HardQuotaFloorPct = p.SoftQuotaFloorPct / 2
	}
	p.VerifierReservePct = pacerPosOrFinite(p.VerifierReservePct, defaultPacerVerifierReserve)
	p.SlowLatencyThreshold = posOr(p.SlowLatencyThreshold, defaultPacerSlowLatencyMs)
	if math.IsNaN(p.ErrorRateTrigger) || math.IsInf(p.ErrorRateTrigger, 0) || p.ErrorRateTrigger <= 0 || p.ErrorRateTrigger > 1 {
		p.ErrorRateTrigger = defaultPacerErrorRateTrigger
	}
	p.CooldownSeconds = posOr(p.CooldownSeconds, defaultPacerCooldownSeconds)
	p.CleanWindowsToExpand = posOr(p.CleanWindowsToExpand, 1)
	return p
}

func pacerSatAddInt(a, b int) int {
	if b > 0 && a > math.MaxInt-b {
		return math.MaxInt
	}
	if b < 0 && a < math.MinInt-b {
		return math.MinInt
	}
	return a + b
}

func pacerSatSubInt(a, b int) int {
	if b < 0 && a > math.MaxInt+b {
		return math.MaxInt
	}
	if b > 0 && a < math.MinInt+b {
		return math.MinInt
	}
	return a - b
}

func pacerSatAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

func pacerSatSubInt64(a, b int64) int64 {
	if b < 0 && a > math.MaxInt64+b {
		return math.MaxInt64
	}
	if b > 0 && a < math.MinInt64+b {
		return math.MinInt64
	}
	return a - b
}

func (e *PacerEngine) evaluateFallback(scopeKey string, in PacerInput, now time.Time) PacerDecision {
	pol := normalizePacerPolicy(in.Policy)
	st := e.states[scopeKey]
	if st == nil {
		st = &pacerScopeState{limit: min(max(pol.InitialConcurrency, pol.MinConcurrency), pol.MaxConcurrency), initialized: true}
		e.states[scopeKey] = st
	}
	prev := st.limit
	var reasons, throttledBuckets []string
	var hardBrake, softDecrease, protectReserve bool

	addSignal := func(cond bool, msg string) {
		if cond {
			softDecrease, reasons = true, append(reasons, msg)
		}
	}
	addSignal(in.RateLimit429Count > 0, fmt.Sprintf("429_rate_limits=%d", in.RateLimit429Count))
	addSignal(in.TimeoutCount > 0, fmt.Sprintf("timeouts=%d", in.TimeoutCount))
	addSignal(in.ErrorRate >= pol.ErrorRateTrigger, fmt.Sprintf("error_rate=%.2f>=%.2f", in.ErrorRate, pol.ErrorRateTrigger))
	addSignal(in.P95LatencyMs > pol.SlowLatencyThreshold, fmt.Sprintf("p95_latency_ms=%d>%d", in.P95LatencyMs, pol.SlowLatencyThreshold))

	buckets := slices.Clone(in.QuotaBuckets)
	slices.SortFunc(buckets, func(a, b QuotaBucketSample) int { return cmp.Compare(a.BucketID, b.BucketID) })
	for _, b := range buckets {
		id := firstNonEmpty(b.BucketID, b.Family, "bucket")
		if b.RemainingPct <= pol.HardQuotaFloorPct {
			hardBrake, throttledBuckets, reasons = true, append(throttledBuckets, id), append(reasons, fmt.Sprintf("bucket %s remaining=%.1f%%<=hard_floor=%.1f%%", id, b.RemainingPct, pol.HardQuotaFloorPct))
			continue
		}
		if b.RemainingPct <= pol.SoftQuotaFloorPct || b.Congested {
			softDecrease, throttledBuckets, reasons = true, append(throttledBuckets, id), append(reasons, fmt.Sprintf("bucket %s soft_throttle remaining=%.1f%% congested=%v", id, b.RemainingPct, b.Congested))
		}
		if b.RemainingPct <= pol.VerifierReservePct && !b.VerifierOnly {
			protectReserve, reasons = true, append(reasons, fmt.Sprintf("bucket %s within verifier_reserve=%.1f%%", id, pol.VerifierReservePct))
		}
	}

	backlog := pacerSatAddInt(in.ReadyTasks, in.QueuedSpawns)
	action, backoffMs := "hold", int64(0)
	switch {
	case hardBrake:
		action, st.limit = "pause", pol.MinConcurrency
	case softDecrease:
		action = "decrease"
		next := int(math.Floor(float64(st.limit) * pol.DecreaseFactor))
		if next >= st.limit && st.limit > pol.MinConcurrency {
			next = st.limit - 1
		}
		st.limit = max(next, pol.MinConcurrency)
	default:
		st.cleanStreak = pacerSatAddInt(st.cleanStreak, 1)
		overLimit := backlog > 0 && (in.ActiveWorkers > math.MaxInt-backlog || pacerSatAddInt(in.ActiveWorkers, backlog) > st.limit)
		hasPressure := backlog > 0 && (overLimit || in.QueuedSpawns > 0 || in.ReadyTasks > in.ActiveWorkers)
		switch {
		case st.cooldownUntilUnix > 0 && now.Unix() < st.cooldownUntilUnix:
			reasons = append(reasons, fmt.Sprintf("cooldown_active_remaining_s=%d", pacerSatSubInt64(st.cooldownUntilUnix, now.Unix())))
		case protectReserve:
			reasons = append(reasons, "holding expansion to protect verifier quota reserve")
		case st.cleanStreak < pol.CleanWindowsToExpand:
			reasons = append(reasons, fmt.Sprintf("clean_streak=%d<%d", st.cleanStreak, pol.CleanWindowsToExpand))
		case !hasPressure:
			st.consecutiveDrops, reasons = 0, append(reasons, "no backlog pressure")
		case st.limit >= pol.MaxConcurrency:
			st.consecutiveDrops, reasons = 0, append(reasons, fmt.Sprintf("at_max_concurrency=%d", pol.MaxConcurrency))
		default:
			action, st.consecutiveDrops = "increase", 0
			st.limit = min(pacerSatAddInt(st.limit, pol.AdditiveStep), pol.MaxConcurrency)
			reasons = append(reasons, fmt.Sprintf("clean_window additive_increase +%d (backlog=%d)", pol.AdditiveStep, backlog))
		}
	}
	if hardBrake || softDecrease {
		st.cleanStreak = 0
		st.consecutiveDrops = pacerSatAddInt(st.consecutiveDrops, 1)
		st.cooldownUntilUnix = pacerSatAddInt64(now.Unix(), int64(pol.CooldownSeconds))
		shift := min(max(pacerSatSubInt(st.consecutiveDrops, 1), 0), 5)
		backoffMs = int64(1000) << shift
		if pol.CooldownSeconds < 32 {
			if maxMs := int64(pol.CooldownSeconds) * 1000; maxMs > 0 {
				backoffMs = min(backoffMs, maxMs)
			}
		}
	}

	dispatchBatch := 0
	if !hardBrake && backlog > 0 {
		dispatchBatch = min(max(pacerSatSubInt(st.limit, in.ActiveWorkers), 0), backlog)
	}
	return PacerDecision{
		ScopeKey: scopeKey, Action: action, PreviousConcurrency: prev, RecommendedConcurrency: st.limit,
		RecommendedDispatchBatch: dispatchBatch, BackoffMs: backoffMs, PauseNonCritical: hardBrake,
		ProtectVerifierReserve: protectReserve || hardBrake, ThrottledBuckets: throttledBuckets,
		CleanWindowStreak: st.cleanStreak, Reasons: reasons,
	}
}
