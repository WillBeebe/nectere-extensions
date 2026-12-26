package helpers

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/fabrica"
	fabricaw5 "github.com/WillBeebe/nectere-extensions/helpers/internal/gatesw5/fabrica"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func fgStrMeta(s string, maxBytes int) (val string, empty, tooLong, validUTF8 bool) {
	return gatesStrMeta(s, maxBytes)
}

func fgErrFromCode(code string) string {
	switch code {
	case "invalid_request":
		return fabrica.ErrorCode(fabrica.ErrInvalidRequest)
	case "no_matching_machine":
		return fabrica.ErrorCode(fabrica.ErrNoMatchingMachine)
	case "budget_exceeded":
		return fabrica.ErrorCode(fabrica.ErrBudgetExceeded)
	case "overflow":
		return fabrica.ErrorCode(fabrica.ErrOverflow)
	case "fenced":
		return fabrica.ErrorCode(fabrica.ErrFenced)
	case "not_found":
		return fabrica.ErrorCode(fabrica.ErrNotFound)
	case "already_expired":
		return fabrica.ErrorCode(fabrica.ErrAlreadyExpired)
	case "request_conflict":
		return fabrica.ErrorCode(fabrica.ErrRequestConflict)
	case "model_not_granted":
		return fabrica.ErrorCode(fabrica.ErrModelNotGranted)
	default:
		return ""
	}
}

const (
	fabricaGuardAgentName            = "fabrica-budget-guard"
	fabricaGuardMaxStateBytes        = 4 << 20 // 4 MiB bounded read-only cap (below 8 MiB NDJSON frame limit)
	fabricaGuardMaxJSONDepth         = 64
	fabricaGuardDefaultBudgetWarnPct = 80.0
	fabricaGuardDefaultBudgetHardPct = 95.0
	fabricaGuardDefaultHoldWarnRatio = 0.50
	fabricaGuardDefaultHoldHighRatio = 0.80
	fabricaGuardDefaultMaxUnsettled  = 4
	fabricaGuardDefaultHoldAgeSec    = 120
	fabricaGuardDefaultMaxFindings   = 128
	fabricaGuardHardMaxFindings      = 256
	fabricaGuardMaxModelSummaries    = 128
	fabricaGuardMaxDetailBytes       = 512
	fabricaGuardMaxMessageBytes      = 1500
	fabricaGuardDefaultSteerLayer    = 3
	fabricaGuardDefaultSteerTTLTurns = 4
)

// FabricaGuardPolicy tunes budget utilization and unsettled-hold thresholds.
type FabricaGuardPolicy struct {
	BudgetWarnPct                   float64 `json:"budget_warn_pct,omitempty"`
	BudgetHardPct                   float64 `json:"budget_hard_pct,omitempty"`
	UnsettledHoldWarnRatio          float64 `json:"unsettled_hold_warn_ratio,omitempty"`
	UnsettledHoldHighRatio          float64 `json:"unsettled_hold_high_ratio,omitempty"`
	MaxUnsettledCallsPerReservation int     `json:"max_unsettled_calls_per_reservation,omitempty"`
	MaxUnsettledHoldAgeSeconds      int64   `json:"max_unsettled_hold_age_seconds,omitempty"`
	ReportAllUnsettledHolds         bool    `json:"report_all_unsettled_holds,omitempty"`
	MaxFindings                     int     `json:"max_findings,omitempty"`
}

// FabricaCallEvent represents one observed or proposed model-gate operation
// audited purely read-only against exported Fabrica scheduler state.
type FabricaCallEvent struct {
	Operation     string             `json:"operation,omitempty"` // "reserve" (default) | "settle" | "check"
	ReservationID string             `json:"reservation_id"`
	FenceToken    uint64             `json:"fence_token"`
	CallID        string             `json:"call_id,omitempty"`
	Model         string             `json:"model,omitempty"`
	Upper         fabrica.ModelUsage `json:"upper,omitempty"`
	Actual        fabrica.ModelUsage `json:"actual,omitempty"`
	StartedAtUTC  string             `json:"started_at_utc,omitempty"`
}

// FabricaMountObservation captures observed host mount metadata for offline
// symlink and physical-alias overlap checks without touching host filesystems.
type FabricaMountObservation struct {
	ReservationID string `json:"reservation_id,omitempty"`
	MachineID     string `json:"machine_id,omitempty"`
	Path          string `json:"path"`
	Kind          string `json:"kind,omitempty"`
	Access        string `json:"access,omitempty"`
	ResolvedPath  string `json:"resolved_path,omitempty"`
	IsSymlink     bool   `json:"is_symlink,omitempty"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
	ActualKind    string `json:"actual_kind,omitempty"`
	DeviceID      uint64 `json:"device_id,omitempty"`
	Inode         uint64 `json:"inode,omitempty"`
}

// FabricaGuardInput configures one deterministic read-only Fabrica audit turn.
// An empty `{}` turn payload is valid and returns ok:true (required for
// non-witness zero-token helpers by extcheck/cli.go).
type FabricaGuardInput struct {
	SwarmID                string                    `json:"swarm_id,omitempty"`
	ScopeKey               string                    `json:"scope_key,omitempty"`
	NowUTC                 string                    `json:"now_utc,omitempty"`
	State                  json.RawMessage           `json:"state,omitempty"`
	StateBase64            string                    `json:"state_base64,omitempty"`
	StatePath              string                    `json:"state_path,omitempty"`
	ArtifactTaskName       string                    `json:"artifact_task_name,omitempty"`
	ArtifactSlot           string                    `json:"artifact_slot,omitempty"`
	Snapshot               json.RawMessage           `json:"snapshot,omitempty"`
	Grants                 json.RawMessage           `json:"grants,omitempty"`
	Controls               json.RawMessage           `json:"controls,omitempty"`
	Requests               []json.RawMessage         `json:"requests,omitempty"`
	CallEvents             []FabricaCallEvent        `json:"call_events,omitempty"`
	ExpectedFences         map[string]uint64         `json:"expected_fences,omitempty"`
	MountObservations      []FabricaMountObservation `json:"mount_observations,omitempty"`
	InspectWorkspaceMounts bool                      `json:"inspect_workspace_mounts,omitempty"`
	MountRoot              string                    `json:"mount_root,omitempty"`
	RequireMountsUnderRoot bool                      `json:"require_mounts_under_root,omitempty"`
	Policy                 FabricaGuardPolicy        `json:"policy,omitempty"`
	FetchFromSidecar       bool                      `json:"fetch_from_sidecar,omitempty"`
	Notify                 bool                      `json:"notify,omitempty"`
	ApplySteer             bool                      `json:"apply_steer,omitempty"`
}

// FabricaGuardFinding captures one deterministic read-only audit finding.
type FabricaGuardFinding struct {
	Code          string `json:"code"`
	Severity      string `json:"severity"` // "critical" | "high" | "warning"
	Category      string `json:"category"` // "state" | "grants" | "controls" | "model_gate" | "budget" | "fence" | "workspace_mount" | "snapshot"
	FabricaError  string `json:"fabrica_error,omitempty"`
	MachineID     string `json:"machine_id,omitempty"`
	ReservationID string `json:"reservation_id,omitempty"`
	RequestID     string `json:"request_id,omitempty"`
	CallID        string `json:"call_id,omitempty"`
	Model         string `json:"model,omitempty"`
	Path          string `json:"path,omitempty"`
	Detail        string `json:"detail"`
}

// FabricaGuardRecommendation describes a recommended Nectere #hazards or
// nex_steer action derived deterministically from audit findings.
type FabricaGuardRecommendation struct {
	Tool      string         `json:"tool"` // "nex_blackboard_put" | "nex_board_post" | "nex_steer"
	Channel   string         `json:"channel,omitempty"`
	Priority  string         `json:"priority"` // "critical" | "high" | "warning"
	Reason    string         `json:"reason"`
	Arguments map[string]any `json:"arguments"`
}

// FabricaModelBudgetStatus summarizes read-only accounting for one granted
// (reservation, model) pair.
type FabricaModelBudgetStatus struct {
	ReservationID        string  `json:"reservation_id"`
	Status               string  `json:"status"`
	Model                string  `json:"model"`
	MaxTokens            int64   `json:"max_tokens,omitempty"`
	ChargedTokens        int64   `json:"charged_tokens"`
	UnsettledTokens      int64   `json:"unsettled_tokens,omitempty"`
	TokenUtilizationPct  float64 `json:"token_utilization_pct,omitempty"`
	MaxSpendMicros       int64   `json:"max_spend_micros,omitempty"`
	ChargedSpendMicros   int64   `json:"charged_spend_micros"`
	UnsettledSpendMicros int64   `json:"unsettled_spend_micros,omitempty"`
	SpendUtilizationPct  float64 `json:"spend_utilization_pct,omitempty"`
	TotalCalls           int     `json:"total_calls"`
	UnsettledCalls       int     `json:"unsettled_calls,omitempty"`
}

// FabricaGuardSummary aggregates deterministic audit counters.
type FabricaGuardSummary struct {
	MachinesAudited         int   `json:"machines_audited"`
	ReservationsAudited     int   `json:"reservations_audited"`
	ActiveReservations      int   `json:"active_reservations"`
	StrictGrantReservations int   `json:"strict_grant_reservations"`
	ModelCallsAudited       int   `json:"model_calls_audited"`
	UnsettledCalls          int   `json:"unsettled_calls"`
	UnsettledTokensHeld     int64 `json:"unsettled_tokens_held"`
	UnsettledSpendMicros    int64 `json:"unsettled_spend_micros"`
	CallEventsAudited       int   `json:"call_events_audited"`
	RequestsAudited         int   `json:"requests_audited"`
	MountsAudited           int   `json:"mounts_audited"`
	FindingsTotal           int   `json:"findings_total"`
	CriticalCount           int   `json:"critical_count"`
	HighCount               int   `json:"high_count"`
	WarningCount            int   `json:"warning_count"`
	TruncatedFindings       int   `json:"truncated_findings,omitempty"`
}

// FabricaGuardResult is the bounded structured output of one audit turn.
type FabricaGuardResult struct {
	ScopeKey             string                       `json:"scope_key"`
	Status               string                       `json:"status"` // "ok" | "warn" | "hazard" | "block"
	Clean                bool                         `json:"clean"`
	Idle                 bool                         `json:"idle,omitempty"`
	StateSHA256          string                       `json:"state_sha256,omitempty"`
	SnapshotSHA256       string                       `json:"snapshot_sha256,omitempty"`
	Summary              FabricaGuardSummary          `json:"summary"`
	ModelBudgets         []FabricaModelBudgetStatus   `json:"model_budgets,omitempty"`
	Findings             []FabricaGuardFinding        `json:"findings"`
	Recommendations      []FabricaGuardRecommendation `json:"recommendations,omitempty"`
	BlackboardPosted     bool                         `json:"blackboard_posted,omitempty"`
	HazardBoardPosted    bool                         `json:"hazard_board_posted,omitempty"`
	SteerPosted          bool                         `json:"steer_posted,omitempty"`
	NotificationWarnings []string                     `json:"notification_warnings,omitempty"`
}

// FabricaGuardEngine implements the non-witness zero-token-helper extension
// "fabrica-budget-guard". It holds no credentials and never mutates scheduler state.
type FabricaGuardEngine struct {
	now func() time.Time
}

// NewFabricaGuardEngine constructs a stateless deterministic Fabrica budget and
// strict-grant audit engine.
func NewFabricaGuardEngine() *FabricaGuardEngine {
	return &FabricaGuardEngine{now: func() time.Time { return time.Now().UTC() }}
}

func (e *FabricaGuardEngine) Name() string { return fabricaGuardAgentName }

func (e *FabricaGuardEngine) Capabilities() []string {
	return []string{"fabrica_state_audit", "strict_grant_audit", "model_call_hold_audit", "workspace_mount_audit", "hazard_advisory"}
}

// HandleTurn audits exported Fabrica state, snapshots, strict grants, host controls,
// model-call events, and workspace mounts purely read-only. Empty `{}` turns
// return ok:true to satisfy extcheck/cli.go non-witness helper conformance.
func (e *FabricaGuardEngine) HandleTurn(ctx context.Context, client exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) (exthelper.TurnResponse, error) {
	if err := ctx.Err(); err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "context cancelled"}, err
	}
	rawPayload := bytes.TrimSpace(req.Payload)
	if len(rawPayload) == 0 {
		if p := strings.TrimSpace(req.Prompt); strings.HasPrefix(p, "{") {
			rawPayload = []byte(p)
		}
	}
	var in FabricaGuardInput
	if len(rawPayload) > 0 {
		if err := fabricaGuardDecodeOuter(rawPayload, &in); err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "invalid fabrica-budget-guard payload"}, fmt.Errorf("fabrica-budget-guard: parse payload: %w", err)
		}
	}
	now := time.Now().UTC()
	if e != nil && e.now != nil {
		now = e.now().UTC()
	}
	if ts := strings.TrimSpace(in.NowUTC); ts != "" {
		parsed, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "invalid now_utc"}, fmt.Errorf("fabrica-budget-guard: invalid now_utc: %w", err)
		}
		now = parsed.UTC()
	}

	swarmID := firstNonEmpty(in.SwarmID, req.SwarmID, auth.SwarmID)
	scopeKey := firstNonEmpty(in.ScopeKey, swarmID, "default")
	wsRoot := firstNonEmpty(req.WorkspaceRoot, auth.WorkspaceRoot)

	stateRaw, mcpCalls, err := fabricaGuardLoadStateBytes(ctx, client, swarmID, wsRoot, in)
	if err != nil {
		return exthelper.TurnResponse{Action: "error", Summary: "failed to load fabrica state", MCPCalls: mcpCalls}, err
	}
	snapRaw, grantsRaw, controlsRaw := bytes.TrimSpace(in.Snapshot), bytes.TrimSpace(in.Grants), bytes.TrimSpace(in.Controls)
	hasInput := len(stateRaw) > 0 || len(snapRaw) > 0 || len(grantsRaw) > 0 || len(controlsRaw) > 0 ||
		len(in.Requests) > 0 || len(in.CallEvents) > 0 || len(in.ExpectedFences) > 0 ||
		len(in.MountObservations) > 0 || in.InspectWorkspaceMounts
	if !hasInput {
		res := FabricaGuardResult{ScopeKey: scopeKey, Status: "ok", Clean: true, Idle: true, Findings: []FabricaGuardFinding{}}
		return exthelper.TurnResponse{Action: "ok", Data: res, MCPCalls: mcpCalls, Summary: "fabrica-budget-guard ok: no fabrica state or inputs supplied (idle)"}, nil
	}

	aud := &fabricaGuardAuditor{
		now: now, policy: fabricaGuardNormalizePolicy(in.Policy), scopeKey: scopeKey, swarmID: swarmID,
		seenMountScopes: make(map[string]fabricaGuardMountScopeRef),
	}

	var parsedState *fabrica.State
	var restoredSched *fabrica.Scheduler
	if len(stateRaw) > 0 {
		aud.stateSHA256 = sha256Hex(stateRaw)
		if parsedState, restoredSched, err = aud.auditStateBytes(stateRaw); err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "invalid fabrica state JSON", MCPCalls: mcpCalls}, fmt.Errorf("fabrica-budget-guard: parse state: %w", err)
		}
	}
	var parsedSnapshot *fabrica.Snapshot
	if len(snapRaw) > 0 {
		aud.snapshotSHA256 = sha256Hex(snapRaw)
		if parsedSnapshot, err = aud.auditSnapshotBytes(snapRaw); err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "invalid fabrica snapshot JSON", MCPCalls: mcpCalls}, fmt.Errorf("fabrica-budget-guard: parse snapshot: %w", err)
		}
	}
	if parsedState != nil && parsedSnapshot != nil {
		aud.crossCheckStateAndSnapshot(parsedState, parsedSnapshot)
	}
	if len(grantsRaw) > 0 || len(controlsRaw) > 0 {
		if err = aud.auditStandaloneGrantsAndControls(grantsRaw, controlsRaw); err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "invalid standalone grants or controls JSON", MCPCalls: mcpCalls}, err
		}
	}
	if len(in.ExpectedFences) > 0 {
		aud.auditExpectedFences(parsedState, in.ExpectedFences)
	}
	if len(in.CallEvents) > 0 {
		if err = aud.auditCallEvents(parsedState, in.CallEvents); err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "invalid call_events input", MCPCalls: mcpCalls}, err
		}
	}
	if len(in.Requests) > 0 {
		aud.auditCandidateRequests(restoredSched, in.Requests)
	}
	if len(in.MountObservations) > 0 {
		aud.auditMountObservations(in.MountObservations)
	}
	if in.InspectWorkspaceMounts {
		mountRoot := firstNonEmpty(in.MountRoot, wsRoot)
		if mountRoot == "" {
			return exthelper.TurnResponse{Action: "error", Summary: "inspect_workspace_mounts requires mount_root or workspace_root", MCPCalls: mcpCalls},
				errors.New("fabrica-budget-guard: inspect_workspace_mounts requires mount_root or workspace_root")
		}
		if err = aud.inspectLocalWorkspaceMounts(mountRoot, in.RequireMountsUnderRoot); err != nil {
			return exthelper.TurnResponse{Action: "error", Summary: "workspace mount inspection failed", MCPCalls: mcpCalls}, err
		}
	}

	res := aud.finalize()
	if in.Notify && client != nil && swarmID != "" && len(res.Findings) > 0 {
		mcpCalls += fabricaGuardDispatchNotifications(ctx, client, &res, in.ApplySteer)
	}
	summary := fmt.Sprintf("fabrica-budget-guard %s: %d finding(s) (critical=%d, high=%d, warning=%d; reservations=%d, model_calls=%d, unsettled=%d)",
		res.Status, res.Summary.FindingsTotal, res.Summary.CriticalCount, res.Summary.HighCount, res.Summary.WarningCount,
		res.Summary.ReservationsAudited, res.Summary.ModelCallsAudited, res.Summary.UnsettledCalls)
	return exthelper.TurnResponse{Action: res.Status, Data: res, MCPCalls: mcpCalls, Summary: summary}, nil
}

func fabricaGuardDispatchNotifications(ctx context.Context, client exthelper.SidecarClient, res *FabricaGuardResult, applySteer bool) int {
	calls := 0
	for _, rec := range res.Recommendations {
		if rec.Tool == "nex_steer" && !applySteer {
			continue
		}
		calls++
		if _, err := client.CallMCP(ctx, rec.Tool, rec.Arguments); err != nil {
			res.NotificationWarnings = append(res.NotificationWarnings, truncateString(rec.Tool+": "+err.Error(), 200))
			continue
		}
		switch rec.Tool {
		case "nex_blackboard_put":
			res.BlackboardPosted = true
		case "nex_board_post":
			res.HazardBoardPosted = true
		case "nex_steer":
			res.SteerPosted = true
		}
	}
	return calls
}

type fabricaGuardMountScopeRef struct {
	reservationID string
	machineID     string
	scope         fabrica.WorkspaceScope
}

type fabricaGuardAuditor struct {
	now             time.Time
	policy          FabricaGuardPolicy
	scopeKey        string
	swarmID         string
	stateSHA256     string
	snapshotSHA256  string
	summary         FabricaGuardSummary
	findings        []FabricaGuardFinding
	modelBudgets    []FabricaModelBudgetStatus
	seenMountScopes map[string]fabricaGuardMountScopeRef
	resByID         map[string]*fabrica.Reservation
	resCharged      map[string]map[string]fabrica.ModelUsage
	resLimits       map[string]map[string]fabrica.ModelLimit
	resKnownCalls   map[string]map[string]fabrica.ModelCall
}

func (a *fabricaGuardAuditor) addFinding(f FabricaGuardFinding) {
	f.Detail = truncateString(strings.TrimSpace(f.Detail), fabricaGuardMaxDetailBytes)
	a.findings = append(a.findings, f)
}

func (a *fabricaGuardAuditor) recordMountScope(resID, machineID string, sc fabrica.WorkspaceScope) {
	key := resID + "\x00" + machineID + "\x00" + sc.Path
	if _, exists := a.seenMountScopes[key]; !exists {
		a.seenMountScopes[key] = fabricaGuardMountScopeRef{reservationID: resID, machineID: machineID, scope: sc}
	}
}

func (a *fabricaGuardAuditor) auditStandaloneGrantsAndControls(grantsRaw, controlsRaw []byte) error {
	var parsedGrants *fabrica.Grants
	if len(grantsRaw) > 0 {
		findings, err := fabricaGuardScanRawJSON(grantsRaw, "grants", true)
		if err != nil {
			return fmt.Errorf("fabrica-budget-guard: parse grants: %w", err)
		}
		for _, f := range findings {
			a.addFinding(f)
		}
		if string(grantsRaw) != "null" {
			var g fabrica.Grants
			if err := fabricaGuardStrictUnmarshal(grantsRaw, &g); err != nil {
				return fmt.Errorf("fabrica-budget-guard: parse grants: %w", err)
			}
			parsedGrants = &g
			a.auditModelLimitSlice("", "", "", "grants", g.Models)
			a.auditWorkspaceScopeSlice("", "", "", "grants", g.Workspace)
			for _, sc := range g.Workspace {
				a.recordMountScope("standalone", "", sc)
			}
		}
	}
	var parsedControls *fabrica.Controls
	if len(controlsRaw) > 0 {
		findings, err := fabricaGuardScanRawJSON(controlsRaw, "controls", false)
		if err != nil {
			return fmt.Errorf("fabrica-budget-guard: parse controls: %w", err)
		}
		for _, f := range findings {
			a.addFinding(f)
		}
		if string(controlsRaw) != "null" {
			var c fabrica.Controls
			if err := fabricaGuardStrictUnmarshal(controlsRaw, &c); err != nil {
				return fmt.Errorf("fabrica-budget-guard: parse controls: %w", err)
			}
			parsedControls = &c
			a.auditControls("standalone", parsedControls)
		}
	}
	if parsedGrants != nil && parsedControls != nil {
		a.auditControlsMatch("standalone", "", "standalone", parsedControls, parsedGrants, 0, 0)
	}
	return nil
}

func (a *fabricaGuardAuditor) auditStateBytes(raw []byte) (*fabrica.State, *fabrica.Scheduler, error) {
	scanFindings, err := fabricaGuardScanRawJSON(raw, "state", false)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range scanFindings {
		a.addFinding(f)
	}
	var st fabrica.State
	if err := fabricaGuardStrictUnmarshal(raw, &st); err != nil {
		return nil, nil, err
	}
	if st.Schema != fabrica.StateSchema {
		a.addFinding(FabricaGuardFinding{
			Code: "unexpected_state_schema", Severity: "critical", Category: "state",
			FabricaError: fabrica.ErrorCode(fabrica.ErrCorruptState),
			Detail:       fmt.Sprintf("unexpected state schema %q, want %q", st.Schema, fabrica.StateSchema),
		})
	}
	if err := fabrica.ValidateInventory(st.Inventory); err != nil {
		a.addFinding(FabricaGuardFinding{
			Code: "invalid_inventory", Severity: "critical", Category: "state",
			FabricaError: fabrica.ErrorCode(err), Detail: err.Error(),
		})
	}

	machinesByID := make(map[string]fabrica.Machine, len(st.Inventory.Machines))
	machines := slices.Clone(st.Inventory.Machines)
	slices.SortFunc(machines, func(x, y fabrica.Machine) int { return cmp.Compare(x.ID, y.ID) })
	for _, m := range machines {
		a.summary.MachinesAudited++
		machinesByID[m.ID] = m
		a.auditControls(m.ID, m.Controls)
	}

	a.resByID = make(map[string]*fabrica.Reservation, len(st.Reservations))
	a.resCharged = make(map[string]map[string]fabrica.ModelUsage, len(st.Reservations))
	a.resLimits = make(map[string]map[string]fabrica.ModelLimit, len(st.Reservations))
	a.resKnownCalls = make(map[string]map[string]fabrica.ModelCall, len(st.Reservations))

	reservations := slices.Clone(st.Reservations)
	slices.SortFunc(reservations, func(x, y fabrica.Reservation) int { return cmp.Compare(x.ID, y.ID) })

	type activeMount struct {
		resID string
		scope fabrica.WorkspaceScope
	}
	activeMachineMounts := make(map[string][]activeMount)
	var computedTotal int64
	computedOwners := make(map[string]int64)
	seenRes := make(map[string]bool, len(reservations))

	for i := range reservations {
		r := &reservations[i]
		a.summary.ReservationsAudited++
		if seenRes[r.ID] {
			a.addFinding(FabricaGuardFinding{
				Code: "duplicate_reservation_id", Severity: "critical", Category: "state",
				FabricaError: fabrica.ErrorCode(fabrica.ErrCorruptState), ReservationID: r.ID,
				Detail: fmt.Sprintf("duplicate reservation id %q in exported state", r.ID),
			})
		}
		seenRes[r.ID] = true
		a.resByID[r.ID] = r

		if r.Status == fabrica.StatusActive {
			a.summary.ActiveReservations++
			if !r.ExpiresAt.IsZero() && !a.now.Before(r.ExpiresAt) {
				a.addFinding(FabricaGuardFinding{
					Code: "expired_active_reservation", Severity: "high", Category: "state",
					FabricaError: fabrica.ErrorCode(fabrica.ErrAlreadyExpired), MachineID: r.MachineID, ReservationID: r.ID,
					Detail: fmt.Sprintf("active reservation %q passed expires_at %s (now=%s)", r.ID, r.ExpiresAt.UTC().Format(time.RFC3339), a.now.Format(time.RFC3339)),
				})
			}
		}
		if r.FenceToken > st.NextSeq {
			a.addFinding(FabricaGuardFinding{
				Code: "fence_token_drift", Severity: "critical", Category: "fence",
				FabricaError: fabrica.ErrorCode(fabrica.ErrFenced), MachineID: r.MachineID, ReservationID: r.ID,
				Detail: fmt.Sprintf("reservation %q fence_token %d exceeds scheduler next_seq %d", r.ID, r.FenceToken, st.NextSeq),
			})
		}
		if r.Grants != nil {
			a.summary.StrictGrantReservations++
			if r.FenceToken == 0 {
				a.addFinding(FabricaGuardFinding{
					Code: "fence_token_drift", Severity: "critical", Category: "fence",
					FabricaError: fabrica.ErrorCode(fabrica.ErrFenced), MachineID: r.MachineID, ReservationID: r.ID,
					Detail: fmt.Sprintf("strict-grant reservation %q has zero fence_token", r.ID),
				})
			}
			a.auditStrictGrants(r, machinesByID)
			if r.Status == fabrica.StatusActive {
				for _, sc := range r.Grants.Workspace {
					activeMachineMounts[r.MachineID] = append(activeMachineMounts[r.MachineID], activeMount{r.ID, sc})
				}
			}
		}
		a.auditReservationModelCalls(r)

		if next, ok := fabricaGuardCheckedAddInt64(computedTotal, r.FinalCost); ok {
			computedTotal = next
		} else {
			a.addFinding(FabricaGuardFinding{
				Code: "credit_budget_overflow", Severity: "critical", Category: "budget",
				FabricaError: fabrica.ErrorCode(fabrica.ErrOverflow), ReservationID: r.ID,
				Detail: "total_spent sum overflows int64 across reservations",
			})
		}
		if nextOwner, ok := fabricaGuardCheckedAddInt64(computedOwners[r.Owner], r.FinalCost); ok {
			computedOwners[r.Owner] = nextOwner
		} else {
			a.addFinding(FabricaGuardFinding{
				Code: "credit_budget_overflow", Severity: "critical", Category: "budget",
				FabricaError: fabrica.ErrorCode(fabrica.ErrOverflow), ReservationID: r.ID,
				Detail: fmt.Sprintf("owner_spent sum overflows int64 for owner %q", r.Owner),
			})
		}
		if r.MaxBudget > 0 && r.FinalCost > r.MaxBudget {
			a.addFinding(FabricaGuardFinding{
				Code: "reservation_budget_exceeded", Severity: "critical", Category: "budget",
				FabricaError: fabrica.ErrorCode(fabrica.ErrBudgetExceeded), ReservationID: r.ID,
				Detail: fmt.Sprintf("reservation %q final_cost %d exceeds max_budget %d", r.ID, r.FinalCost, r.MaxBudget),
			})
		}
	}

	// Cross-reservation write-mount overlap on the same machine.
	for _, mid := range fabricaGuardSortedKeys(activeMachineMounts) {
		entries := activeMachineMounts[mid]
		for i := 0; i < len(entries); i++ {
			for j := i + 1; j < len(entries); j++ {
				ei, ej := entries[i], entries[j]
				if ei.resID != ej.resID && (ei.scope.Access == "read_write" || ej.scope.Access == "read_write") && fabricaGuardPathsOverlap(ei.scope.Path, ej.scope.Path) {
					a.addFinding(FabricaGuardFinding{
						Code: "overlapping_workspace_mount", Severity: "high", Category: "workspace_mount",
						MachineID: mid, ReservationID: ei.resID, Path: ei.scope.Path,
						Detail: fmt.Sprintf("active reservations %q (%s %s) and %q (%s %s) overlap on machine %q",
							ei.resID, ei.scope.Path, ei.scope.Access, ej.resID, ej.scope.Path, ej.scope.Access, mid),
					})
				}
			}
		}
	}

	// Credit accounting & headroom.
	if computedTotal != st.TotalSpent {
		a.addFinding(FabricaGuardFinding{
			Code: "credit_accounting_drift", Severity: "critical", Category: "budget",
			FabricaError: fabrica.ErrorCode(fabrica.ErrCorruptState),
			Detail:       fmt.Sprintf("state total_spent %d does not match reservation sum %d", st.TotalSpent, computedTotal),
		})
	}
	a.checkCreditBudget("cluster", st.TotalSpent, st.Inventory.TotalBudget)

	ownerSet := make(map[string]struct{}, len(st.Inventory.OwnerBudgets)+len(st.OwnerSpent))
	for o := range st.Inventory.OwnerBudgets {
		ownerSet[o] = struct{}{}
	}
	for o := range st.OwnerSpent {
		ownerSet[o] = struct{}{}
	}
	// Mirror fabrica/state.go restore: owners with computed spend but omitted from owner_spent are drift too.
	for o := range computedOwners {
		ownerSet[o] = struct{}{}
	}
	for _, owner := range fabricaGuardSortedKeys(ownerSet) {
		if st.OwnerSpent[owner] != computedOwners[owner] {
			a.addFinding(FabricaGuardFinding{
				Code: "credit_accounting_drift", Severity: "critical", Category: "budget",
				FabricaError: fabrica.ErrorCode(fabrica.ErrCorruptState),
				Detail:       fmt.Sprintf("owner_spent[%q]=%d does not match reservation sum %d", owner, st.OwnerSpent[owner], computedOwners[owner]),
			})
		}
		if limit := st.Inventory.OwnerBudgets[owner]; limit > 0 {
			a.checkCreditBudget("owner:"+owner, st.OwnerSpent[owner], limit)
		}
	}

	// Purely in-memory restore validates remaining invariants (overcommit, device IDs, request/grant fingerprints).
	sched, restoreErr := fabrica.RestoreScheduler(st, fabrica.WithClock(fabrica.NewManualClock(a.now)))
	if restoreErr != nil {
		a.addFinding(FabricaGuardFinding{
			Code: "state_restore_rejected", Severity: "critical", Category: "state",
			FabricaError: fabrica.ErrorCode(restoreErr), Detail: restoreErr.Error(),
		})
	}
	return &st, sched, nil
}

func (a *fabricaGuardAuditor) auditControls(machineID string, c *fabrica.Controls) {
	if c == nil {
		return
	}
	if len(c.Models) > 0 && !c.ModelGate {
		a.addFinding(FabricaGuardFinding{
			Code: "controls_enforcement_missing", Severity: "critical", Category: "controls",
			FabricaError: fabrica.ErrorCode(fabrica.ErrInvalidInventory), MachineID: machineID,
			Detail: fmt.Sprintf("machine %q declares %d model ceiling(s) with model_gate=false", machineID, len(c.Models)),
		})
	}
	if len(c.Workspace) > 0 && !c.WorkspaceIsolation {
		a.addFinding(FabricaGuardFinding{
			Code: "controls_enforcement_missing", Severity: "critical", Category: "controls",
			FabricaError: fabrica.ErrorCode(fabrica.ErrInvalidInventory), MachineID: machineID,
			Detail: fmt.Sprintf("machine %q declares %d workspace scope(s) with workspace_isolation=false", machineID, len(c.Workspace)),
		})
	}
	before := len(a.findings)
	a.auditModelLimitSlice("", machineID, "", "controls", c.Models)
	a.auditWorkspaceScopeSlice("", machineID, "", "controls", c.Workspace)
	for _, sc := range c.Workspace {
		a.recordMountScope("", machineID, sc)
	}
	if _, err := fabrica.NormalizeGrants(&fabrica.Grants{Models: c.Models, Workspace: c.Workspace}); err != nil && len(a.findings) == before {
		a.addFinding(FabricaGuardFinding{
			Code: "controls_invalid_scope", Severity: "critical", Category: "controls",
			FabricaError: fabrica.ErrorCode(err), MachineID: machineID,
			Detail: fmt.Sprintf("machine %q controls validation failed: %v", machineID, err),
		})
	}
}

func (a *fabricaGuardAuditor) auditModelLimitSlice(resID, machineID, reqID, category string, models []fabrica.ModelLimit) {
	in := make([]fabricaw5.ModelLimitIn, 0, min(len(models), 512))
	for i := 0; i < len(models) && i < 512; i++ {
		m := models[i]
		val, empty, tooLong, validUTF8 := fgStrMeta(m.Model, 512)
		in = append(in, fabricaw5.ModelLimitIn{
			Model: val, ModelEmpty: empty, ModelTooLong: tooLong, ModelValidUtf8: validUTF8,
			MaxTokens: m.MaxTokens, MaxSpendMicros: m.MaxSpendMicros,
		})
	}
	res, err := fabricaw5.TryAuditModelLimits(in, len(models) > 512)
	if err != nil || !res.Ok {
		a.addFinding(FabricaGuardFinding{
			Code: "invalid_model_limit", Severity: "critical", Category: category,
			FabricaError: fabrica.ErrorCode(fabrica.ErrInvalidRequest),
			MachineID:    machineID, ReservationID: resID, RequestID: reqID,
			Detail: fmt.Sprintf("model limit audit failed (%v / %s)", err, res.ErrCode),
		})
		return
	}
	for _, t := range res.Tags {
		m := models[t.Index]
		var detail string
		switch t.ExtraA {
		case "bad_id":
			detail = fmt.Sprintf("invalid model identifier %q (exact non-empty ID without wildcards/whitespace/control chars required)", m.Model)
		case "bad_caps":
			detail = fmt.Sprintf("model %q requires non-negative limits with at least one positive cap (max_tokens=%d, max_spend_micros=%d)", m.Model, m.MaxTokens, m.MaxSpendMicros)
		case "dup_id":
			detail = fmt.Sprintf("duplicate model limit entry for %q", m.Model)
		}
		a.addFinding(FabricaGuardFinding{
			Code: t.Code, Severity: t.Severity, Category: category,
			FabricaError: fgErrFromCode(t.FabricaErr),
			MachineID:    machineID, ReservationID: resID, RequestID: reqID, Model: m.Model, Detail: detail,
		})
	}
}

func (a *fabricaGuardAuditor) auditWorkspaceScopeSlice(resID, machineID, reqID, category string, scopes []fabrica.WorkspaceScope) {
	in := make([]fabricaw5.WorkspaceScopeIn, 0, min(len(scopes), 512))
	for i := 0; i < len(scopes) && i < 512; i++ {
		sc := scopes[i]
		kVal, kEmpty, kTL, kU8 := fgStrMeta(sc.Kind, 64)
		pVal, pEmpty, pTL, pU8 := fgStrMeta(sc.Path, 1024)
		aVal, aEmpty, aTL, aU8 := fgStrMeta(sc.Access, 64)
		in = append(in, fabricaw5.WorkspaceScopeIn{
			Kind: kVal, KindEmpty: kEmpty, KindTooLong: kTL, KindUtf8: kU8,
			Path: pVal, PathEmpty: pEmpty, PathTooLong: pTL, PathUtf8: pU8,
			Access: aVal, AccessEmpty: aEmpty, AccessTooLong: aTL, AccessUtf8: aU8,
		})
	}
	res, err := fabricaw5.TryAuditWorkspaceScopes(in, len(scopes) > 512)
	if err != nil || !res.Ok {
		a.addFinding(FabricaGuardFinding{
			Code: "invalid_workspace_scope", Severity: "critical", Category: "workspace_mount",
			FabricaError: fabrica.ErrorCode(fabrica.ErrInvalidRequest),
			MachineID:    machineID, ReservationID: resID, RequestID: reqID,
			Detail: fmt.Sprintf("workspace scope audit failed (%v / %s)", err, res.ErrCode),
		})
		return
	}
	for _, t := range res.Tags {
		var detail string
		switch {
		case t.Code == "overlapping_workspace_mount" && t.ExtraA == "dup_path":
			detail = fmt.Sprintf("duplicate workspace mount path %q in %s", t.Path, category)
		case t.Code == "overlapping_workspace_mount":
			detail = fmt.Sprintf("overlapping workspace mounts %q and parent %q in %s", t.Path, t.ExtraA, category)
		case t.ExtraA == "bad_path":
			detail = fmt.Sprintf("invalid workspace mount path %q (clean absolute non-root POSIX path required)", scopes[t.Index].Path)
		case t.ExtraA == "bad_kind":
			detail = fmt.Sprintf("unsupported workspace kind %q for path %q (want file, directory, or repo)", scopes[t.Index].Kind, scopes[t.Index].Path)
		case t.ExtraA == "bad_access":
			detail = fmt.Sprintf("unsupported workspace access %q for path %q (want read or read_write)", scopes[t.Index].Access, scopes[t.Index].Path)
		}
		pathOut := t.Path
		if t.Code == "invalid_workspace_scope" && t.Index >= 0 && int(t.Index) < len(scopes) {
			pathOut = scopes[t.Index].Path
		}
		a.addFinding(FabricaGuardFinding{
			Code: t.Code, Severity: t.Severity, Category: t.Category,
			FabricaError: fgErrFromCode(t.FabricaErr),
			MachineID:    machineID, ReservationID: resID, RequestID: reqID, Path: pathOut, Detail: detail,
		})
	}
}

func (a *fabricaGuardAuditor) auditStrictGrants(r *fabrica.Reservation, machines map[string]fabrica.Machine) {
	a.auditModelLimitSlice(r.ID, r.MachineID, r.RequestID, "grants", r.Grants.Models)
	a.auditWorkspaceScopeSlice(r.ID, r.MachineID, r.RequestID, "grants", r.Grants.Workspace)
	for _, sc := range r.Grants.Workspace {
		a.recordMountScope(r.ID, r.MachineID, sc)
	}
	limits := make(map[string]fabrica.ModelLimit, len(r.Grants.Models))
	for _, ml := range r.Grants.Models {
		if _, exists := limits[ml.Model]; !exists {
			limits[ml.Model] = ml
		}
	}
	a.resLimits[r.ID] = limits
	if r.Status != fabrica.StatusActive {
		return
	}
	m, ok := machines[r.MachineID]
	if !ok {
		a.addFinding(FabricaGuardFinding{
			Code: "unknown_machine", Severity: "critical", Category: "controls",
			FabricaError: fabrica.ErrorCode(fabrica.ErrCorruptState), MachineID: r.MachineID, ReservationID: r.ID,
			Detail: fmt.Sprintf("active strict reservation %q references unknown machine %q", r.ID, r.MachineID),
		})
		return
	}
	a.auditControlsMatch(r.ID, r.RequestID, m.ID, m.Controls, r.Grants, r.CPUMilli, r.MemoryMiB)
}

func toF5ModelLimits(ms []fabrica.ModelLimit) []fabricaw5.ModelLimitIn {
	out := make([]fabricaw5.ModelLimitIn, 0, min(len(ms), 512))
	for i := 0; i < len(ms) && i < 512; i++ {
		val, empty, tl, u8 := fgStrMeta(ms[i].Model, 512)
		out = append(out, fabricaw5.ModelLimitIn{
			Model: val, ModelEmpty: empty, ModelTooLong: tl, ModelValidUtf8: u8,
			MaxTokens: ms[i].MaxTokens, MaxSpendMicros: ms[i].MaxSpendMicros,
		})
	}
	return out
}

func toF5WorkspaceScopes(ws []fabrica.WorkspaceScope) []fabricaw5.WorkspaceScopeIn {
	out := make([]fabricaw5.WorkspaceScopeIn, 0, min(len(ws), 512))
	for i := 0; i < len(ws) && i < 512; i++ {
		kVal, kEmpty, kTL, kU8 := fgStrMeta(ws[i].Kind, 64)
		pVal, pEmpty, pTL, pU8 := fgStrMeta(ws[i].Path, 1024)
		aVal, aEmpty, aTL, aU8 := fgStrMeta(ws[i].Access, 64)
		out = append(out, fabricaw5.WorkspaceScopeIn{
			Kind: kVal, KindEmpty: kEmpty, KindTooLong: kTL, KindUtf8: kU8,
			Path: pVal, PathEmpty: pEmpty, PathTooLong: pTL, PathUtf8: pU8,
			Access: aVal, AccessEmpty: aEmpty, AccessTooLong: aTL, AccessUtf8: aU8,
		})
	}
	return out
}

func (a *fabricaGuardAuditor) auditControlsMatch(resID, reqID, machineID string, c *fabrica.Controls, g *fabrica.Grants, cpuMilli, memMiB int64) {
	if g == nil {
		return
	}
	var cCPU, cMem, cMG, cWI bool
	var cModels []fabricaw5.ModelLimitIn
	var cWS []fabricaw5.WorkspaceScopeIn
	overflow := len(g.Models) > 512 || len(g.Workspace) > 512
	if c != nil {
		cCPU, cMem, cMG, cWI = c.CPU, c.Memory, c.ModelGate, c.WorkspaceIsolation
		overflow = overflow || len(c.Models) > 512 || len(c.Workspace) > 512
		cModels = toF5ModelLimits(c.Models)
		cWS = toF5WorkspaceScopes(c.Workspace)
	}
	res, err := fabricaw5.TryAuditControlsMatch(
		c != nil, cCPU, cMem, cMG, cWI,
		cModels, cWS, toF5ModelLimits(g.Models), toF5WorkspaceScopes(g.Workspace),
		cpuMilli, memMiB, overflow,
	)
	if err != nil || !res.Ok {
		a.addFinding(FabricaGuardFinding{
			Code: "controls_mismatch", Severity: "critical", Category: "controls",
			FabricaError: fabrica.ErrorCode(fabrica.ErrNoMatchingMachine),
			MachineID:    machineID, ReservationID: resID, RequestID: reqID,
			Detail: fmt.Sprintf("machine %q controls audit failed (%v / %s)", machineID, err, res.ErrCode),
		})
		return
	}
	for _, t := range res.Tags {
		switch t.Code {
		case "controls_mismatch":
			a.addFinding(FabricaGuardFinding{
				Code: "controls_mismatch", Severity: "critical", Category: "controls",
				FabricaError: fabrica.ErrorCode(fabrica.ErrNoMatchingMachine),
				MachineID:    machineID, ReservationID: resID, RequestID: reqID,
				Detail: fmt.Sprintf("machine %q controls missing or insufficient to enforce strict grant (cpu_req=%d, mem_req=%d)", machineID, cpuMilli, memMiB),
			})
		case "controls_model_ceiling_exceeded":
			want := g.Models[t.Index]
			a.addFinding(FabricaGuardFinding{
				Code: "controls_model_ceiling_exceeded", Severity: "critical", Category: "controls",
				FabricaError: fabrica.ErrorCode(fabrica.ErrNoMatchingMachine),
				MachineID:    machineID, ReservationID: resID, RequestID: reqID, Model: want.Model,
				Detail: fmt.Sprintf("machine %q controls do not cover model %q ceiling (max_tokens=%d, max_spend_micros=%d)", machineID, want.Model, want.MaxTokens, want.MaxSpendMicros),
			})
		case "controls_workspace_mismatch":
			want := g.Workspace[t.Index]
			a.addFinding(FabricaGuardFinding{
				Code: "controls_workspace_mismatch", Severity: "critical", Category: "controls",
				FabricaError: fabrica.ErrorCode(fabrica.ErrNoMatchingMachine),
				MachineID:    machineID, ReservationID: resID, RequestID: reqID, Path: want.Path,
				Detail: fmt.Sprintf("machine %q controls do not authorize workspace scope %s (%s, %s)", machineID, want.Path, want.Kind, want.Access),
			})
		}
	}
}

func (a *fabricaGuardAuditor) checkPreCallBounds(resID, callID, model string, upper fabrica.ModelUsage, limit fabrica.ModelLimit) bool {
	res, err := fabricaw5.TryCheckPreCallBounds(upper.Tokens, upper.SpendMicros, limit.MaxTokens, limit.MaxSpendMicros)
	if err != nil {
		a.addFinding(FabricaGuardFinding{
			Code: "negative_model_bound", Severity: "critical", Category: "model_gate",
			FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
			ReservationID: resID, CallID: callID, Model: model, Detail: err.Error(),
		})
		return false
	}
	if res.NegBound {
		a.addFinding(FabricaGuardFinding{
			Code: "negative_model_bound", Severity: "critical", Category: "model_gate",
			FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
			ReservationID: resID, CallID: callID, Model: model,
			Detail: fmt.Sprintf("call %q has negative pre-call bound (tokens=%d, spend_micros=%d)", callID, upper.Tokens, upper.SpendMicros),
		})
	}
	if res.ZeroCappedDim {
		a.addFinding(FabricaGuardFinding{
			Code: "zero_upper_bound_on_capped_dimension", Severity: "critical", Category: "model_gate",
			FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
			ReservationID: resID, CallID: callID, Model: model,
			Detail: fmt.Sprintf("call %q on model %q has zero pre-call upper bound on capped dimension (upper=%+v, limit=max_tokens:%d/max_spend_micros:%d)",
				callID, model, upper, limit.MaxTokens, limit.MaxSpendMicros),
		})
	}
	if res.BudgetExceeded {
		a.addFinding(FabricaGuardFinding{
			Code: "model_budget_exceeded", Severity: "critical", Category: "budget",
			FabricaError:  fabrica.ErrorCode(fabrica.ErrBudgetExceeded),
			ReservationID: resID, CallID: callID, Model: model,
			Detail: fmt.Sprintf("call %q upper bound (tokens=%d, spend_micros=%d) exceeds model %q grant cap (max_tokens=%d, max_spend_micros=%d)",
				callID, upper.Tokens, upper.SpendMicros, model, limit.MaxTokens, limit.MaxSpendMicros),
		})
	}
	return res.OkBounds
}

func (a *fabricaGuardAuditor) auditReservationModelCalls(r *fabrica.Reservation) {
	charged := make(map[string]fabrica.ModelUsage)
	unsettledTok, unsettledSpend := make(map[string]int64), make(map[string]int64)
	unsettledCnt, totalCalls := make(map[string]int), make(map[string]int)
	knownCalls := make(map[string]fabrica.ModelCall, len(r.ModelCalls))
	a.resCharged[r.ID], a.resKnownCalls[r.ID] = charged, knownCalls

	limits := a.resLimits[r.ID]
	grantedNames := fabricaGuardSortedKeys(limits)
	totalUnsettled := 0
	isClosed := r.Status != fabrica.StatusActive || (!r.ExpiresAt.IsZero() && !a.now.Before(r.ExpiresAt))

	for _, callID := range fabricaGuardSortedKeys(r.ModelCalls) {
		call := r.ModelCalls[callID]
		knownCalls[callID] = call
		a.summary.ModelCallsAudited++
		totalCalls[call.Model]++

		if !fabricaGuardValidGrantID(callID) {
			a.addFinding(FabricaGuardFinding{
				Code: "invalid_call_id", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
				ReservationID: r.ID, CallID: callID, Model: call.Model,
				Detail: fmt.Sprintf("invalid call_id %q on reservation %q", callID, r.ID),
			})
		}
		if r.Grants == nil {
			a.addFinding(FabricaGuardFinding{
				Code: "substituted_model_id", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrModelNotGranted),
				ReservationID: r.ID, CallID: callID, Model: call.Model,
				Detail: fmt.Sprintf("model call %q (%q) recorded on capacity-only reservation %q without strict grants", callID, call.Model, r.ID),
			})
			continue
		}
		limit, granted := limits[call.Model]
		if !granted {
			a.addFinding(FabricaGuardFinding{
				Code: "substituted_model_id", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrModelNotGranted),
				ReservationID: r.ID, CallID: callID, Model: call.Model,
				Detail: fmt.Sprintf("model %q on call %q is not granted on reservation %q%s", call.Model, callID, r.ID, fabricaGuardModelSubstitutionHint(call.Model, grantedNames)),
			})
			continue
		}

		a.checkPreCallBounds(r.ID, callID, call.Model, call.Upper, limit)
		if call.Actual.Tokens < 0 || call.Actual.SpendMicros < 0 || call.Actual.Tokens > call.Upper.Tokens || call.Actual.SpendMicros > call.Upper.SpendMicros {
			a.addFinding(FabricaGuardFinding{
				Code: "settlement_exceeds_upper_bound", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
				ReservationID: r.ID, CallID: callID, Model: call.Model,
				Detail: fmt.Sprintf("call %q actual usage (tokens=%d, spend_micros=%d) violates upper bound (tokens=%d, spend_micros=%d)",
					callID, call.Actual.Tokens, call.Actual.SpendMicros, call.Upper.Tokens, call.Upper.SpendMicros),
			})
		}
		if !call.Settled && (call.Actual.Tokens != 0 || call.Actual.SpendMicros != 0) {
			a.addFinding(FabricaGuardFinding{
				Code: "unsettled_call_has_actual_usage", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
				ReservationID: r.ID, CallID: callID, Model: call.Model,
				Detail: fmt.Sprintf("unsettled call %q carries non-zero actual usage (tokens=%d, spend_micros=%d)", callID, call.Actual.Tokens, call.Actual.SpendMicros),
			})
		}

		amount := call.Upper
		if call.Settled {
			amount = call.Actual
		} else {
			totalUnsettled++
			a.summary.UnsettledCalls++
			unsettledCnt[call.Model]++
			if n, ok := fabricaGuardCheckedAddInt64(unsettledTok[call.Model], call.Upper.Tokens); ok {
				unsettledTok[call.Model] = n
			}
			if n, ok := fabricaGuardCheckedAddInt64(unsettledSpend[call.Model], call.Upper.SpendMicros); ok {
				unsettledSpend[call.Model] = n
			}
			if n, ok := fabricaGuardCheckedAddInt64(a.summary.UnsettledTokensHeld, call.Upper.Tokens); ok {
				a.summary.UnsettledTokensHeld = n
			}
			if n, ok := fabricaGuardCheckedAddInt64(a.summary.UnsettledSpendMicros, call.Upper.SpendMicros); ok {
				a.summary.UnsettledSpendMicros = n
			}
			if isClosed {
				a.addFinding(FabricaGuardFinding{
					Code: "unsettled_upper_bound_leak", Severity: "high", Category: "budget",
					ReservationID: r.ID, CallID: callID, Model: call.Model,
					Detail: fmt.Sprintf("unsettled upper-bound hold (tokens=%d, spend_micros=%d) leaked on %s reservation %q", call.Upper.Tokens, call.Upper.SpendMicros, r.Status, r.ID),
				})
			} else if a.policy.ReportAllUnsettledHolds {
				a.addFinding(FabricaGuardFinding{
					Code: "unsettled_upper_bound_hold", Severity: "warning", Category: "budget",
					ReservationID: r.ID, CallID: callID, Model: call.Model,
					Detail: fmt.Sprintf("active reservation %q holds unsettled upper bound on call %q (tokens=%d, spend_micros=%d)", r.ID, callID, call.Upper.Tokens, call.Upper.SpendMicros),
				})
			}
		}

		used := charged[call.Model]
		nextT, okT := fabricaGuardCheckedAddInt64(used.Tokens, amount.Tokens)
		nextS, okS := fabricaGuardCheckedAddInt64(used.SpendMicros, amount.SpendMicros)
		if !okT || !okS {
			a.addFinding(FabricaGuardFinding{
				Code: "model_budget_overflow", Severity: "critical", Category: "budget",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrOverflow),
				ReservationID: r.ID, CallID: callID, Model: call.Model,
				Detail: fmt.Sprintf("cumulative model %q accounting overflows int64 on reservation %q", call.Model, r.ID),
			})
			continue
		}
		charged[call.Model] = fabrica.ModelUsage{Tokens: nextT, SpendMicros: nextS}
	}

	if !isClosed && totalUnsettled > a.policy.MaxUnsettledCallsPerReservation {
		a.addFinding(FabricaGuardFinding{
			Code: "unsettled_upper_bound_leak", Severity: "high", Category: "budget", ReservationID: r.ID,
			Detail: fmt.Sprintf("active reservation %q has %d unsettled upper-bound holds (threshold=%d)", r.ID, totalUnsettled, a.policy.MaxUnsettledCallsPerReservation),
		})
	}

	for _, modelName := range grantedNames {
		limit, used := limits[modelName], charged[modelName]
		heldTok, heldSpend, heldCnt := unsettledTok[modelName], unsettledSpend[modelName], unsettledCnt[modelName]
		mb, err := fabricaw5.TryEvaluateModelBudget(
			used.Tokens, used.SpendMicros, heldTok, heldSpend,
			limit.MaxTokens, limit.MaxSpendMicros, int64(heldCnt),
			r.Status == fabrica.StatusActive, isClosed,
			a.policy.BudgetWarnPct, a.policy.BudgetHardPct,
			a.policy.UnsettledHoldWarnRatio, a.policy.UnsettledHoldHighRatio,
		)
		if err != nil {
			mb = fabricaGuardFallbackModelBudget(
				used.Tokens, used.SpendMicros, heldTok, heldSpend,
				limit.MaxTokens, limit.MaxSpendMicros, heldCnt,
				r.Status == fabrica.StatusActive, isClosed,
				a.policy.BudgetWarnPct, a.policy.BudgetHardPct,
				a.policy.UnsettledHoldWarnRatio, a.policy.UnsettledHoldHighRatio,
			)
		}
		if len(a.modelBudgets) < fabricaGuardMaxModelSummaries {
			a.modelBudgets = append(a.modelBudgets, FabricaModelBudgetStatus{
				ReservationID: r.ID, Status: string(r.Status), Model: modelName,
				MaxTokens: limit.MaxTokens, ChargedTokens: used.Tokens, UnsettledTokens: heldTok,
				TokenUtilizationPct: mb.TokUtilRounded,
				MaxSpendMicros:      limit.MaxSpendMicros, ChargedSpendMicros: used.SpendMicros, UnsettledSpendMicros: heldSpend,
				SpendUtilizationPct: mb.SpendUtilRounded,
				TotalCalls:          totalCalls[modelName], UnsettledCalls: heldCnt,
			})
		}
		switch mb.BudgetKind {
		case "exceeded":
			a.addFinding(FabricaGuardFinding{
				Code: "model_budget_exceeded", Severity: "critical", Category: "budget",
				FabricaError: fabrica.ErrorCode(fabrica.ErrBudgetExceeded), ReservationID: r.ID, Model: modelName,
				Detail: fmt.Sprintf("cumulative charged usage (tokens=%d/%d, spend_micros=%d/%d) exceeds grant on reservation %q",
					used.Tokens, limit.MaxTokens, used.SpendMicros, limit.MaxSpendMicros, r.ID),
			})
		case "hard":
			a.addFinding(FabricaGuardFinding{
				Code: "model_budget_near_exhaustion", Severity: "high", Category: "budget", ReservationID: r.ID, Model: modelName,
				Detail: fmt.Sprintf("model %q budget utilization %.1f%% >= hard threshold %.1f%% on active reservation %q", modelName, mb.MaxPct, a.policy.BudgetHardPct, r.ID),
			})
		case "warn":
			a.addFinding(FabricaGuardFinding{
				Code: "model_budget_pressure", Severity: "warning", Category: "budget", ReservationID: r.ID, Model: modelName,
				Detail: fmt.Sprintf("model %q budget utilization %.1f%% >= warn threshold %.1f%% on active reservation %q", modelName, mb.MaxPct, a.policy.BudgetWarnPct, r.ID),
			})
		}
		switch mb.HoldKind {
		case "leak":
			a.addFinding(FabricaGuardFinding{
				Code: "unsettled_upper_bound_leak", Severity: "high", Category: "budget", ReservationID: r.ID, Model: modelName,
				Detail: fmt.Sprintf("%d unsettled hold(s) lock %.1f%% of model %q grant cap on active reservation %q (tokens=%d, spend_micros=%d)", heldCnt, mb.HoldRatio*100, modelName, r.ID, heldTok, heldSpend),
			})
		case "hold":
			a.addFinding(FabricaGuardFinding{
				Code: "unsettled_upper_bound_hold", Severity: "warning", Category: "budget", ReservationID: r.ID, Model: modelName,
				Detail: fmt.Sprintf("%d unsettled hold(s) lock %.1f%% of model %q grant cap on active reservation %q (tokens=%d, spend_micros=%d)", heldCnt, mb.HoldRatio*100, modelName, r.ID, heldTok, heldSpend),
			})
		}
	}
}

func (a *fabricaGuardAuditor) auditExpectedFences(st *fabrica.State, expected map[string]uint64) {
	for _, resID := range fabricaGuardSortedKeys(expected) {
		wantFence := expected[resID]
		if wantFence == 0 {
			a.addFinding(FabricaGuardFinding{
				Code: "fence_token_drift", Severity: "critical", Category: "fence",
				FabricaError: fabrica.ErrorCode(fabrica.ErrFenced), ReservationID: resID,
				Detail: fmt.Sprintf("caller holds zero fence_token for reservation %q", resID),
			})
			continue
		}
		if st == nil {
			continue
		}
		r, ok := a.resByID[resID]
		if !ok {
			a.addFinding(FabricaGuardFinding{
				Code: "reservation_not_found", Severity: "high", Category: "fence",
				FabricaError: fabrica.ErrorCode(fabrica.ErrNotFound), ReservationID: resID,
				Detail: fmt.Sprintf("expected_fences references unknown reservation %q", resID),
			})
		} else if r.FenceToken != wantFence {
			a.addFinding(FabricaGuardFinding{
				Code: "fence_token_drift", Severity: "critical", Category: "fence",
				FabricaError: fabrica.ErrorCode(fabrica.ErrFenced), ReservationID: resID,
				Detail: fmt.Sprintf("reservation %q fence_token drifted: caller observed %d, state holds %d", resID, wantFence, r.FenceToken),
			})
		}
	}
}

func (a *fabricaGuardAuditor) auditCallEvents(st *fabrica.State, events []FabricaCallEvent) error {
	simCalls := make(map[string]map[string]fabrica.ModelCall)
	simCharged := make(map[string]map[string]fabrica.ModelUsage)
	simStarted := make(map[string]map[string]time.Time)

	getCalls := func(id string) map[string]fabrica.ModelCall {
		if m, ok := simCalls[id]; ok {
			return m
		}
		cp := make(map[string]fabrica.ModelCall, len(a.resKnownCalls[id]))
		for k, v := range a.resKnownCalls[id] {
			cp[k] = v
		}
		simCalls[id] = cp
		return cp
	}
	getCharged := func(id string) map[string]fabrica.ModelUsage {
		if m, ok := simCharged[id]; ok {
			return m
		}
		cp := make(map[string]fabrica.ModelUsage, len(a.resCharged[id]))
		for k, v := range a.resCharged[id] {
			cp[k] = v
		}
		simCharged[id] = cp
		return cp
	}

	for idx, ev := range events {
		a.summary.CallEventsAudited++
		op := firstNonEmpty(strings.ToLower(ev.Operation), "reserve")
		var startedAt time.Time
		if ts := strings.TrimSpace(ev.StartedAtUTC); ts != "" && (op == "reserve" || op == "settle" || op == "check") {
			parsed, err := time.Parse(time.RFC3339, ts)
			if err != nil {
				return fmt.Errorf("fabrica-budget-guard: call_events[%d] invalid started_at_utc: %w", idx, err)
			}
			startedAt = parsed.UTC()
		}

		var r *fabrica.Reservation
		var resFence uint64
		var resActive, resExpired, resHasGrants, modelGranted, callExists bool
		var existing fabrica.ModelCall
		var limit fabrica.ModelLimit
		var used fabrica.ModelUsage

		calls, charged := getCalls(ev.ReservationID), getCharged(ev.ReservationID)
		existing, callExists = calls[ev.CallID]
		if st != nil {
			r = a.resByID[ev.ReservationID]
			if r != nil {
				resFence = r.FenceToken
				resActive = r.Status == fabrica.StatusActive
				resExpired = !r.ExpiresAt.IsZero() && !a.now.Before(r.ExpiresAt)
				resHasGrants = r.Grants != nil
				limits := a.resLimits[r.ID]
				limit, modelGranted = limits[ev.Model]
				used = charged[ev.Model]
			}
		}
		if op == "settle" && callExists {
			used = charged[existing.Model]
		}
		opNorm := strings.TrimSpace(strings.ToLower(ev.Operation))
		opVal, opEmpty, opTL, opU8 := fgStrMeta(opNorm, 64)
		cidVal, cidEmpty, cidTL, cidU8 := fgStrMeta(ev.CallID, 512)
		stepOut, stepErr := fabricaw5.TryEvaluateCallEventStep(fabricaw5.CallEventIn{
			Op:                  opVal,
			OpEmpty:             opEmpty,
			OpTooLong:           opTL || !opU8,
			FenceToken:          ev.FenceToken,
			CallId:              cidVal,
			CallIdEmpty:         cidEmpty,
			CallIdTooLong:       cidTL,
			CallIdUtf8:          cidU8,
			ModelEmpty:          ev.Model == "",
			UpperTokens:         ev.Upper.Tokens,
			UpperSpend:          ev.Upper.SpendMicros,
			ActualTokens:        ev.Actual.Tokens,
			ActualSpend:         ev.Actual.SpendMicros,
			HasState:            st != nil,
			ResFound:            r != nil,
			ResFence:            resFence,
			ResActive:           resActive,
			ResExpired:          resExpired,
			ResHasGrants:        resHasGrants,
			CallExists:          callExists,
			ExistingSettled:     existing.Settled,
			ExistingModelMatch:  !(ev.Model != "" && existing.Model != "" && ev.Model != existing.Model),
			ExistingActualMatch: existing.Actual == ev.Actual,
			ExistingUpperTok:    existing.Upper.Tokens,
			ExistingUpperSpend:  existing.Upper.SpendMicros,
			ModelGranted:        modelGranted,
			LimitTokens:         limit.MaxTokens,
			LimitSpend:          limit.MaxSpendMicros,
			CurUsedTokens:       used.Tokens,
			CurUsedSpend:        used.SpendMicros,
		})
		if stepErr != nil {
			return fmt.Errorf("fabrica-budget-guard: call_events[%d]: %w", idx, stepErr)
		}
		if stepOut.RejectedFence {
			detail := fmt.Sprintf("%s event on reservation %q has zero fence_token", op, ev.ReservationID)
			if ev.FenceToken != 0 && r != nil {
				detail = fmt.Sprintf("%s event on reservation %q carries stale fence_token %d (current=%d)", op, r.ID, ev.FenceToken, r.FenceToken)
			}
			a.addFinding(FabricaGuardFinding{
				Code: "fence_token_drift", Severity: "critical", Category: "fence",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrFenced),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model, Detail: detail,
			})
		}
		if stepOut.RejectedInactive && r != nil {
			sev, cat, verb := "critical", "model_gate", fmt.Sprintf("ReserveModelCall %q attempted on inactive/expired reservation %q (status=%s)", ev.CallID, r.ID, r.Status)
			callID, model := ev.CallID, ev.Model
			if op == "check" {
				sev, cat, verb = "high", "fence", fmt.Sprintf("check event observes inactive/expired reservation %q (status=%s)", r.ID, r.Status)
				callID, model = "", ""
			}
			a.addFinding(FabricaGuardFinding{
				Code: "call_on_inactive_reservation", Severity: sev, Category: cat,
				FabricaError:  fabrica.ErrorCode(fabrica.ErrAlreadyExpired),
				ReservationID: r.ID, CallID: callID, Model: model, Detail: verb,
			})
		}
		switch stepOut.FindingCode {
		case "unsupported_call_operation":
			a.addFinding(FabricaGuardFinding{
				Code: "unsupported_call_operation", Severity: "high", Category: "model_gate",
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
				Detail: fmt.Sprintf("unsupported call_event operation %q (want reserve, settle, or check)", ev.Operation),
			})
		case "reservation_not_found":
			a.addFinding(FabricaGuardFinding{
				Code: "reservation_not_found", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrNotFound),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
				Detail: fmt.Sprintf("%s event references unknown reservation %q", op, ev.ReservationID),
			})
		case "invalid_call_id":
			a.addFinding(FabricaGuardFinding{
				Code: "invalid_call_id", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
				Detail: fmt.Sprintf("%s event has invalid call_id %q", op, ev.CallID),
			})
		case "duplicate_call_id_retry":
			a.addFinding(FabricaGuardFinding{
				Code: "duplicate_call_id_retry", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrRequestConflict),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
				Detail: fmt.Sprintf("duplicate ReserveModelCall call_id %q on reservation %q (even identical retries conflict)", ev.CallID, ev.ReservationID),
			})
		case "substituted_model_id":
			detail := ""
			if op == "settle" {
				detail = fmt.Sprintf("SettleModelCall %q reports model %q differing from reserved model %q", ev.CallID, ev.Model, existing.Model)
			} else if r != nil && !resHasGrants {
				detail = fmt.Sprintf("ReserveModelCall %q (%q) denied on capacity-only reservation %q", ev.CallID, ev.Model, r.ID)
			} else if r != nil {
				detail = fmt.Sprintf("ReserveModelCall %q attempted ungranted/substituted model %q on reservation %q%s", ev.CallID, ev.Model, r.ID, fabricaGuardModelSubstitutionHint(ev.Model, fabricaGuardSortedKeys(a.resLimits[r.ID])))
			}
			a.addFinding(FabricaGuardFinding{
				Code: "substituted_model_id", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrModelNotGranted),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model, Detail: detail,
			})
		case "precall_failed":
			if stepOut.PrecallNeg {
				a.addFinding(FabricaGuardFinding{
					Code: "negative_model_bound", Severity: "critical", Category: "model_gate",
					FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
					ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
					Detail: fmt.Sprintf("call %q has negative pre-call bound (tokens=%d, spend_micros=%d)", ev.CallID, ev.Upper.Tokens, ev.Upper.SpendMicros),
				})
			}
			if stepOut.PrecallZeroCap {
				a.addFinding(FabricaGuardFinding{
					Code: "zero_upper_bound_on_capped_dimension", Severity: "critical", Category: "model_gate",
					FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
					ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
					Detail: fmt.Sprintf("call %q on model %q has zero pre-call upper bound on capped dimension (upper=%+v, limit=max_tokens:%d/max_spend_micros:%d)",
						ev.CallID, ev.Model, ev.Upper, limit.MaxTokens, limit.MaxSpendMicros),
				})
			}
			if stepOut.PrecallExceeded {
				a.addFinding(FabricaGuardFinding{
					Code: "model_budget_exceeded", Severity: "critical", Category: "budget",
					FabricaError:  fabrica.ErrorCode(fabrica.ErrBudgetExceeded),
					ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
					Detail: fmt.Sprintf("call %q upper bound (tokens=%d, spend_micros=%d) exceeds model %q grant cap (max_tokens=%d, max_spend_micros=%d)",
						ev.CallID, ev.Upper.Tokens, ev.Upper.SpendMicros, ev.Model, limit.MaxTokens, limit.MaxSpendMicros),
				})
			}
		case "model_budget_overflow":
			a.addFinding(FabricaGuardFinding{
				Code: "model_budget_overflow", Severity: "critical", Category: "budget",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrOverflow),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
				Detail: fmt.Sprintf("ReserveModelCall %q overflows cumulative model %q accounting", ev.CallID, ev.Model),
			})
		case "model_budget_exceeded":
			a.addFinding(FabricaGuardFinding{
				Code: "model_budget_exceeded", Severity: "critical", Category: "budget",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrBudgetExceeded),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
				Detail: fmt.Sprintf("ReserveModelCall %q would exceed model %q cap (projected tokens=%d/%d, spend_micros=%d/%d)",
					ev.CallID, ev.Model, stepOut.NextUsedTokens, limit.MaxTokens, stepOut.NextUsedSpend, limit.MaxSpendMicros),
			})
		case "settlement_for_unknown_call":
			a.addFinding(FabricaGuardFinding{
				Code: "settlement_for_unknown_call", Severity: "high", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrNotFound),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: ev.Model,
				Detail: fmt.Sprintf("SettleModelCall %q references unknown call_id on reservation %q", ev.CallID, ev.ReservationID),
			})
		case "conflicting_settlement_retry":
			a.addFinding(FabricaGuardFinding{
				Code: "conflicting_settlement_retry", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrRequestConflict),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: existing.Model,
				Detail: fmt.Sprintf("SettleModelCall %q conflicts with already-settled actual usage (have=%+v, got=%+v)", ev.CallID, existing.Actual, ev.Actual),
			})
		case "settlement_exceeds_upper_bound":
			a.addFinding(FabricaGuardFinding{
				Code: "settlement_exceeds_upper_bound", Severity: "critical", Category: "model_gate",
				FabricaError:  fabrica.ErrorCode(fabrica.ErrInvalidRequest),
				ReservationID: ev.ReservationID, CallID: ev.CallID, Model: existing.Model,
				Detail: fmt.Sprintf("SettleModelCall %q actual usage (tokens=%d, spend_micros=%d) exceeds upper bound (tokens=%d, spend_micros=%d)",
					ev.CallID, ev.Actual.Tokens, ev.Actual.SpendMicros, existing.Upper.Tokens, existing.Upper.SpendMicros),
			})
		}

		if stepOut.MutateReserve {
			if r != nil {
				charged[ev.Model] = fabrica.ModelUsage{Tokens: stepOut.NextUsedTokens, SpendMicros: stepOut.NextUsedSpend}
			}
			calls[ev.CallID] = fabrica.ModelCall{Model: ev.Model, Upper: ev.Upper}
			if !startedAt.IsZero() {
				if simStarted[ev.ReservationID] == nil {
					simStarted[ev.ReservationID] = make(map[string]time.Time)
				}
				simStarted[ev.ReservationID][ev.CallID] = startedAt
			}
		} else if stepOut.MutateSettle {
			charged[existing.Model] = fabrica.ModelUsage{Tokens: stepOut.NextUsedTokens, SpendMicros: stepOut.NextUsedSpend}
			existing.Settled, existing.Actual = true, ev.Actual
			calls[ev.CallID] = existing
			delete(simStarted[ev.ReservationID], ev.CallID)
		}
	}

	for _, resID := range fabricaGuardSortedKeys(simStarted) {
		for _, cid := range fabricaGuardSortedKeys(simStarted[resID]) {
			if age := int64(a.now.Sub(simStarted[resID][cid]).Seconds()); age >= a.policy.MaxUnsettledHoldAgeSeconds {
				call := simCalls[resID][cid]
				a.addFinding(FabricaGuardFinding{
					Code: "unsettled_upper_bound_leak", Severity: "high", Category: "budget",
					ReservationID: resID, CallID: cid, Model: call.Model,
					Detail: fmt.Sprintf("call %q upper-bound hold (tokens=%d, spend_micros=%d) remained unsettled for %ds (>=%ds threshold)", cid, call.Upper.Tokens, call.Upper.SpendMicros, age, a.policy.MaxUnsettledHoldAgeSeconds),
				})
			}
		}
	}
	return nil
}

func (a *fabricaGuardAuditor) auditCandidateRequests(sched *fabrica.Scheduler, rawReqs []json.RawMessage) {
	for idx, raw := range rawReqs {
		a.summary.RequestsAudited++
		label := fmt.Sprintf("requests[%d]", idx)
		scanFindings, err := fabricaGuardScanRawJSON(raw, label, false)
		if err != nil {
			a.addFinding(FabricaGuardFinding{
				Code: "invalid_strict_grant_request", Severity: "critical", Category: "grants",
				FabricaError: fabrica.ErrorCode(fabrica.ErrInvalidRequest),
				Detail:       fmt.Sprintf("%s invalid JSON: %v", label, err),
			})
			continue
		}
		for _, f := range scanFindings {
			a.addFinding(f)
		}
		req, err := fabrica.LoadReserveRequestJSON(bytes.NewReader(raw))
		if err != nil {
			a.addFinding(FabricaGuardFinding{
				Code: "invalid_strict_grant_request", Severity: "critical", Category: "grants",
				FabricaError: fabrica.ErrorCode(err),
				Detail:       fmt.Sprintf("%s rejected by strict Fabrica request decoder: %v", label, err),
			})
			continue
		}
		if req.Grants != nil {
			a.auditModelLimitSlice("", "", req.RequestID, "grants", req.Grants.Models)
			a.auditWorkspaceScopeSlice("", "", req.RequestID, "grants", req.Grants.Workspace)
			for _, sc := range req.Grants.Workspace {
				a.recordMountScope(req.RequestID, "", sc)
			}
		}
		if err := fabrica.ValidateReserveRequest(req); err != nil {
			a.addFinding(FabricaGuardFinding{
				Code: "invalid_reserve_request", Severity: "critical", Category: "grants",
				FabricaError: fabrica.ErrorCode(err), RequestID: req.RequestID,
				Detail: fmt.Sprintf("%s failed ValidateReserveRequest: %v", label, err),
			})
			continue
		}
		if sched != nil {
			if _, planErr := sched.Plan(req); planErr != nil {
				sev := "high"
				if errors.Is(planErr, fabrica.ErrNoMatchingMachine) || errors.Is(planErr, fabrica.ErrBudgetExceeded) {
					sev = "critical"
				}
				a.addFinding(FabricaGuardFinding{
					Code: "request_placement_blocked", Severity: sev, Category: "controls",
					FabricaError: fabrica.ErrorCode(planErr), RequestID: req.RequestID,
					Detail: fmt.Sprintf("candidate request %q cannot be placed under current inventory/controls: %v", req.RequestID, planErr),
				})
			}
		}
	}
}

func (a *fabricaGuardAuditor) auditSnapshotBytes(raw []byte) (*fabrica.Snapshot, error) {
	scanFindings, err := fabricaGuardScanRawJSON(raw, "snapshot", false)
	if err != nil {
		return nil, err
	}
	for _, f := range scanFindings {
		a.addFinding(f)
	}
	var snap fabrica.Snapshot
	if err := fabricaGuardStrictUnmarshal(raw, &snap); err != nil {
		return nil, err
	}
	if !fabricaGuardCountersReconcile(snap.UsedCPUMilli, snap.FreeCPUMilli, snap.TotalCPUMilli) ||
		!fabricaGuardCountersReconcile(snap.UsedMemoryMiB, snap.FreeMemoryMiB, snap.TotalMemoryMiB) ||
		!fabricaGuardCountersReconcile(snap.UsedAccelerators, snap.FreeAccelerators, snap.TotalAccelerators) {
		a.addFinding(FabricaGuardFinding{
			Code: "snapshot_capacity_inconsistency", Severity: "critical", Category: "snapshot",
			Detail: fmt.Sprintf("cluster snapshot capacity counters inconsistent (cpu=%d+%d!=%d, mem=%d+%d!=%d, accel=%d+%d!=%d)",
				snap.UsedCPUMilli, snap.FreeCPUMilli, snap.TotalCPUMilli, snap.UsedMemoryMiB, snap.FreeMemoryMiB, snap.TotalMemoryMiB,
				snap.UsedAccelerators, snap.FreeAccelerators, snap.TotalAccelerators),
		})
	}
	machines := slices.Clone(snap.Machines)
	slices.SortFunc(machines, func(x, y fabrica.MachineStatus) int { return cmp.Compare(x.ID, y.ID) })
	for _, m := range machines {
		if a.stateSHA256 == "" {
			a.summary.MachinesAudited++
			a.auditControls(m.ID, m.Controls)
		}
		if !fabricaGuardCountersReconcile(m.CPUMilliUsed, m.CPUMilliFree, m.CPUMilliTotal) ||
			!fabricaGuardCountersReconcile(m.MemoryMiBUsed, m.MemoryMiBFree, m.MemoryMiBTotal) {
			a.addFinding(FabricaGuardFinding{
				Code: "snapshot_capacity_inconsistency", Severity: "critical", Category: "snapshot", MachineID: m.ID,
				Detail: fmt.Sprintf("machine %q snapshot CPU/memory counters do not reconcile", m.ID),
			})
		}
		for _, ac := range m.Accelerators {
			if !fabricaGuardCountersReconcile(ac.Used, ac.Free, ac.Total) {
				a.addFinding(FabricaGuardFinding{
					Code: "snapshot_capacity_inconsistency", Severity: "critical", Category: "snapshot", MachineID: m.ID, Model: ac.Model,
					Detail: fmt.Sprintf("machine %q accelerator %q counters inconsistent (used=%d, free=%d, total=%d)", m.ID, ac.Model, ac.Used, ac.Free, ac.Total),
				})
			}
		}
		if m.Cordoned && m.ActiveReservations > 0 {
			a.addFinding(FabricaGuardFinding{
				Code: "cordoned_machine_active_load", Severity: "warning", Category: "snapshot", MachineID: m.ID,
				Detail: fmt.Sprintf("cordoned machine %q still hosts %d active reservation(s)", m.ID, m.ActiveReservations),
			})
		}
	}
	if snap.TotalSpent < 0 || snap.TotalBudget < 0 {
		a.addFinding(FabricaGuardFinding{
			Code: "snapshot_budget_inconsistency", Severity: "critical", Category: "budget",
			Detail: fmt.Sprintf("negative snapshot cluster budget fields (spent=%d, budget=%d)", snap.TotalSpent, snap.TotalBudget),
		})
	} else if a.stateSHA256 == "" {
		a.checkCreditBudget("cluster", snap.TotalSpent, snap.TotalBudget)
	}
	owners := slices.Clone(snap.Owners)
	slices.SortFunc(owners, func(x, y fabrica.OwnerBudgetStatus) int { return cmp.Compare(x.Owner, y.Owner) })
	for _, ob := range owners {
		if ob.Spent < 0 || ob.Limit < 0 || ob.Remaining < 0 {
			a.addFinding(FabricaGuardFinding{
				Code: "snapshot_budget_inconsistency", Severity: "critical", Category: "budget",
				Detail: fmt.Sprintf("owner %q has negative snapshot budget counters (spent=%d, limit=%d, remaining=%d)", ob.Owner, ob.Spent, ob.Limit, ob.Remaining),
			})
			continue
		}
		if !ob.Unlimited && ob.Limit > 0 {
			if wantRem := max(ob.Limit-ob.Spent, 0); ob.Remaining != wantRem {
				a.addFinding(FabricaGuardFinding{
					Code: "snapshot_budget_inconsistency", Severity: "critical", Category: "budget",
					Detail: fmt.Sprintf("owner %q snapshot remaining=%d does not match max(limit-spent,0)=%d", ob.Owner, ob.Remaining, wantRem),
				})
			}
			if a.stateSHA256 == "" {
				a.checkCreditBudget("owner:"+ob.Owner, ob.Spent, ob.Limit)
			}
		}
	}
	return &snap, nil
}

func (a *fabricaGuardAuditor) crossCheckStateAndSnapshot(st *fabrica.State, snap *fabrica.Snapshot) {
	if snap.TotalSpent != st.TotalSpent || snap.TotalBudget != st.Inventory.TotalBudget {
		a.addFinding(FabricaGuardFinding{
			Code: "snapshot_state_drift", Severity: "high", Category: "snapshot",
			Detail: fmt.Sprintf("snapshot budget (spent=%d, budget=%d) differs from exported state (spent=%d, budget=%d)",
				snap.TotalSpent, snap.TotalBudget, st.TotalSpent, st.Inventory.TotalBudget),
		})
	}
	if snap.ActiveReservations != a.summary.ActiveReservations {
		a.addFinding(FabricaGuardFinding{
			Code: "snapshot_state_drift", Severity: "high", Category: "snapshot",
			Detail: fmt.Sprintf("snapshot active_reservations=%d differs from exported state active count=%d", snap.ActiveReservations, a.summary.ActiveReservations),
		})
	}
}

func fabricaGuardFallbackModelBudget(
	usedTok, usedSpend, heldTok, heldSpend, maxTok, maxSpend int64,
	heldCnt int, isActive, isClosed bool,
	warnPct, hardPct, holdWarnRatio, holdHighRatio float64,
) fabricaw5.ModelBudgetEval {
	var tokPct, spendPct float64
	if maxTok > 0 {
		tokPct = (float64(usedTok) / float64(maxTok)) * 100.0
	}
	if maxSpend > 0 {
		spendPct = (float64(usedSpend) / float64(maxSpend)) * 100.0
	}
	maxPct := max(tokPct, spendPct)
	budgetKind := "ok"
	if (maxTok > 0 && usedTok > maxTok) || (maxSpend > 0 && usedSpend > maxSpend) {
		budgetKind = "exceeded"
	} else if isActive {
		if maxPct >= hardPct {
			budgetKind = "hard"
		} else if maxPct >= warnPct {
			budgetKind = "warn"
		}
	}
	var holdRatio float64
	holdKind := "ok"
	if !isClosed && heldCnt > 0 {
		if maxTok > 0 {
			holdRatio = max(holdRatio, float64(heldTok)/float64(maxTok))
		}
		if maxSpend > 0 {
			holdRatio = max(holdRatio, float64(heldSpend)/float64(maxSpend))
		}
		if holdRatio >= holdHighRatio {
			holdKind = "leak"
		} else if holdRatio >= holdWarnRatio {
			holdKind = "hold"
		}
	}
	return fabricaw5.ModelBudgetEval{
		TokPct:           tokPct,
		SpendPct:         spendPct,
		TokUtilRounded:   math.Round(tokPct*100) / 100,
		SpendUtilRounded: math.Round(spendPct*100) / 100,
		BudgetKind:       budgetKind,
		MaxPct:           maxPct,
		HoldKind:         holdKind,
		HoldRatio:        holdRatio,
	}
}

func (a *fabricaGuardAuditor) checkCreditBudget(scope string, spent, limit int64) {
	ev, err := fabricaw5.TryEvaluateCreditBudget(spent, limit, a.policy.BudgetWarnPct, a.policy.BudgetHardPct)
	if err != nil {
		if limit <= 0 {
			return
		}
		pct := (float64(spent) / float64(limit)) * 100.0
		ev = fabricaw5.CreditBudgetEval{Status: "ok", Pct: pct}
		if spent > limit {
			ev.Status = "exceeded"
		} else if pct >= a.policy.BudgetHardPct {
			ev.Status = "hard"
		} else if pct >= a.policy.BudgetWarnPct {
			ev.Status = "warn"
		}
	}
	switch ev.Status {
	case "exceeded":
		a.addFinding(FabricaGuardFinding{
			Code: "credit_budget_exceeded", Severity: "critical", Category: "budget",
			FabricaError: fabrica.ErrorCode(fabrica.ErrBudgetExceeded),
			Detail:       fmt.Sprintf("%s spent %d exceeds credit budget %d", scope, spent, limit),
		})
	case "hard":
		a.addFinding(FabricaGuardFinding{
			Code: "credit_budget_near_exhaustion", Severity: "high", Category: "budget",
			Detail: fmt.Sprintf("%s credit budget utilization %.1f%% (%d/%d) >= hard threshold %.1f%%", scope, ev.Pct, spent, limit, a.policy.BudgetHardPct),
		})
	case "warn":
		a.addFinding(FabricaGuardFinding{
			Code: "credit_budget_pressure", Severity: "warning", Category: "budget",
			Detail: fmt.Sprintf("%s credit budget utilization %.1f%% (%d/%d) >= warn threshold %.1f%%", scope, ev.Pct, spent, limit, a.policy.BudgetWarnPct),
		})
	}
}

func (a *fabricaGuardAuditor) auditMountObservations(obs []FabricaMountObservation) {
	sorted := slices.Clone(obs)
	slices.SortFunc(sorted, func(x, y FabricaMountObservation) int {
		if c := cmp.Compare(x.MachineID, y.MachineID); c != 0 {
			return c
		}
		if c := cmp.Compare(x.ReservationID, y.ReservationID); c != 0 {
			return c
		}
		return cmp.Compare(x.Path, y.Path)
	})
	a.summary.MountsAudited += len(sorted)
	in := make([]fabricaw5.MountObsIn, 0, min(len(sorted), 512))
	resolvedPaths := make([]string, len(sorted))
	for i := 0; i < len(sorted) && i < 512; i++ {
		o := sorted[i]
		cleanDecl := path.Clean(o.Path)
		cleanRes := cleanDecl
		if rp := strings.TrimSpace(o.ResolvedPath); rp != "" {
			cleanRes = path.Clean(rp)
		}
		resolvedPaths[i] = cleanRes
		pVal, pEmpty, pTL, pU8 := fgStrMeta(o.Path, 1024)
		cpVal, _, cpTL, cpU8 := fgStrMeta(cleanDecl, 1024)
		rpVal, _, rpTL, rpU8 := fgStrMeta(cleanRes, 1024)
		mVal, _, mTL, mU8 := fgStrMeta(o.MachineID, 256)
		rVal, _, rTL, rU8 := fgStrMeta(o.ReservationID, 256)
		kVal, kEmpty, kTL, kU8 := fgStrMeta(strings.ToLower(strings.TrimSpace(o.Kind)), 64)
		akVal, akEmpty, akTL, akU8 := fgStrMeta(strings.ToLower(strings.TrimSpace(o.ActualKind)), 64)
		accVal, _, accTL, accU8 := fgStrMeta(o.Access, 64)
		in = append(in, fabricaw5.MountObsIn{
			MachineId: mVal, MachineIdTooLong: mTL, MachineIdUtf8: mU8,
			ReservationId: rVal, ReservationIdTooLong: rTL, ReservationIdUtf8: rU8,
			Path: pVal, PathEmpty: pEmpty, PathTooLong: pTL, PathUtf8: pU8,
			CleanPath: cpVal, CleanPathTooLong: cpTL, CleanPathUtf8: cpU8,
			ResolvedPath: rpVal, ResolvedPathTooLong: rpTL, ResolvedPathUtf8: rpU8,
			Kind: kVal, KindEmpty: kEmpty, KindTooLong: kTL, KindUtf8: kU8,
			Access: accVal, AccessTooLong: accTL, AccessUtf8: accU8,
			ActualKind: akVal, ActualKindEmpty: akEmpty, ActualKindTooLong: akTL, ActualKindUtf8: akU8,
			IsSymlink: o.IsSymlink, SymlinkEmpty: strings.TrimSpace(o.SymlinkTarget) == "",
			DeviceId: o.DeviceID, Inode: o.Inode, OrigIndex: int64(i),
		})
	}
	res, err := fabricaw5.TryAuditMountObservations(in, len(sorted) > 512)
	if err != nil || !res.Ok {
		a.auditMountObservationsFallback(sorted)
		return
	}
	for _, idx := range res.InvalidPathIdxs {
		o := sorted[idx]
		a.addFinding(FabricaGuardFinding{
			Code: "invalid_workspace_scope", Severity: "critical", Category: "workspace_mount",
			MachineID: o.MachineID, ReservationID: o.ReservationID, Path: o.Path,
			Detail: fmt.Sprintf("observed workspace mount path %q is not a clean absolute non-root POSIX path", o.Path),
		})
	}
	for _, idx := range res.SymlinkIdxs {
		o := sorted[idx]
		a.addFinding(FabricaGuardFinding{
			Code: "symlinked_workspace_mount", Severity: "critical", Category: "workspace_mount",
			MachineID: o.MachineID, ReservationID: o.ReservationID, Path: o.Path,
			Detail: fmt.Sprintf("workspace mount %q involves a symlink or redirected target (resolved=%q, symlink_target=%q, actual_kind=%q)", o.Path, resolvedPaths[idx], o.SymlinkTarget, strings.ToLower(strings.TrimSpace(o.ActualKind))),
		})
	}
	for _, idx := range res.KindMismatchIdxs {
		o := sorted[idx]
		a.addFinding(FabricaGuardFinding{
			Code: "workspace_mount_kind_mismatch", Severity: "high", Category: "workspace_mount",
			MachineID: o.MachineID, ReservationID: o.ReservationID, Path: o.Path,
			Detail: fmt.Sprintf("workspace mount %q declared kind %q disagrees with observed kind %q", o.Path, strings.ToLower(strings.TrimSpace(o.Kind)), strings.ToLower(strings.TrimSpace(o.ActualKind))),
		})
	}
	for _, ov := range res.Overlaps {
		ri, rj := sorted[ov.IdxA], sorted[ov.IdxB]
		reason := "resolved path overlap"
		if ov.InodeAlias {
			reason = fmt.Sprintf("shared device/inode (%d:%d)", ri.DeviceID, ri.Inode)
		}
		a.addFinding(FabricaGuardFinding{
			Code: "overlapping_workspace_mount", Severity: "critical", Category: "workspace_mount",
			MachineID: firstNonEmpty(ri.MachineID, rj.MachineID), ReservationID: firstNonEmpty(ri.ReservationID, rj.ReservationID),
			Path:   ri.Path,
			Detail: fmt.Sprintf("workspace mounts %q (-> %q) and %q (-> %q) physically overlap via %s", ri.Path, resolvedPaths[ov.IdxA], rj.Path, resolvedPaths[ov.IdxB], reason),
		})
	}
}

func (a *fabricaGuardAuditor) auditMountObservationsFallback(sorted []FabricaMountObservation) {
	type resolvedEntry struct {
		obs          FabricaMountObservation
		resolvedPath string
	}
	resolved := make([]resolvedEntry, 0, len(sorted))
	for _, o := range sorted {
		if !fabricaGuardValidPOSIXMountPath(o.Path) {
			a.addFinding(FabricaGuardFinding{
				Code: "invalid_workspace_scope", Severity: "critical", Category: "workspace_mount",
				MachineID: o.MachineID, ReservationID: o.ReservationID, Path: o.Path,
				Detail: fmt.Sprintf("observed workspace mount path %q is not a clean absolute non-root POSIX path", o.Path),
			})
		}
		cleanDecl := path.Clean(o.Path)
		cleanRes := cleanDecl
		if rp := strings.TrimSpace(o.ResolvedPath); rp != "" {
			cleanRes = path.Clean(rp)
		}
		actualKind, declKind := strings.ToLower(strings.TrimSpace(o.ActualKind)), strings.ToLower(strings.TrimSpace(o.Kind))
		if o.IsSymlink || strings.TrimSpace(o.SymlinkTarget) != "" || actualKind == "symlink" || cleanRes != cleanDecl {
			a.addFinding(FabricaGuardFinding{
				Code: "symlinked_workspace_mount", Severity: "critical", Category: "workspace_mount",
				MachineID: o.MachineID, ReservationID: o.ReservationID, Path: o.Path,
				Detail: fmt.Sprintf("workspace mount %q involves a symlink or redirected target (resolved=%q, symlink_target=%q, actual_kind=%q)", o.Path, cleanRes, o.SymlinkTarget, actualKind),
			})
		} else if actualKind != "" && declKind != "" && actualKind != declKind {
			a.addFinding(FabricaGuardFinding{
				Code: "workspace_mount_kind_mismatch", Severity: "high", Category: "workspace_mount",
				MachineID: o.MachineID, ReservationID: o.ReservationID, Path: o.Path,
				Detail: fmt.Sprintf("workspace mount %q declared kind %q disagrees with observed kind %q", o.Path, declKind, actualKind),
			})
		}
		resolved = append(resolved, resolvedEntry{o, cleanRes})
	}
	for i := 0; i < len(resolved); i++ {
		for j := i + 1; j < len(resolved); j++ {
			ri, rj := resolved[i], resolved[j]
			sameRes := ri.obs.ReservationID != "" && ri.obs.ReservationID == rj.obs.ReservationID
			if ri.obs.MachineID != rj.obs.MachineID && !sameRes {
				continue
			}
			inodeAlias := ri.obs.Inode != 0 && rj.obs.Inode != 0 && ri.obs.DeviceID == rj.obs.DeviceID && ri.obs.Inode == rj.obs.Inode
			if !inodeAlias && !fabricaGuardPathsOverlap(ri.resolvedPath, rj.resolvedPath) {
				continue
			}
			if !sameRes && !inodeAlias && ri.obs.Access == "read" && rj.obs.Access == "read" {
				continue
			}
			reason := "resolved path overlap"
			if inodeAlias {
				reason = fmt.Sprintf("shared device/inode (%d:%d)", ri.obs.DeviceID, ri.obs.Inode)
			}
			a.addFinding(FabricaGuardFinding{
				Code: "overlapping_workspace_mount", Severity: "critical", Category: "workspace_mount",
				MachineID: firstNonEmpty(ri.obs.MachineID, rj.obs.MachineID), ReservationID: firstNonEmpty(ri.obs.ReservationID, rj.obs.ReservationID),
				Path:   ri.obs.Path,
				Detail: fmt.Sprintf("workspace mounts %q (-> %q) and %q (-> %q) physically overlap via %s", ri.obs.Path, ri.resolvedPath, rj.obs.Path, rj.resolvedPath, reason),
			})
		}
	}
}

// inspectLocalWorkspaceMounts audits declared workspace mounts strictly confined
// inside mountRoot via os.OpenRoot + component Lstat + O_NOFOLLOW + os.SameFile.
func (a *fabricaGuardAuditor) inspectLocalWorkspaceMounts(mountRoot string, requireUnderRoot bool) error {
	absRoot, err := filepath.Abs(strings.TrimSpace(mountRoot))
	if err != nil {
		return fmt.Errorf("fabrica-budget-guard: invalid mount_root: %w", err)
	}
	evalRoot := absRoot
	if resolved, rerr := filepath.EvalSymlinks(absRoot); rerr == nil {
		evalRoot = resolved
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return fmt.Errorf("fabrica-budget-guard: open mount_root: %w", err)
	}
	defer root.Close()

	type inspectedMount struct {
		ref  fabricaGuardMountScopeRef
		info fs.FileInfo
	}
	var inspected []inspectedMount

	for _, k := range fabricaGuardSortedKeys(a.seenMountScopes) {
		ref := a.seenMountScopes[k]
		rel, inside := fabricaGuardRelWithinRoot(absRoot, evalRoot, ref.scope.Path, true)
		if !inside {
			if requireUnderRoot {
				a.addFinding(FabricaGuardFinding{
					Code: "workspace_mount_outside_root", Severity: "critical", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace mount %q escapes configured mount_root", ref.scope.Path),
				})
			}
			continue
		}
		a.summary.MountsAudited++
		if rel == "." {
			// Mount equals mount_root itself: reject if the declared path is a symlink alias of the root.
			if li, lerr := os.Lstat(filepath.FromSlash(ref.scope.Path)); lerr == nil && li.Mode()&os.ModeSymlink != 0 {
				a.addFinding(FabricaGuardFinding{
					Code: "symlinked_workspace_mount", Severity: "critical", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace mount %q equals mount_root but is itself a symlink", ref.scope.Path),
				})
				continue
			}
		}

		var leafInfo fs.FileInfo
		prefix, bad := "", false
		for i, part := range strings.Split(rel, "/") {
			if prefix == "" {
				prefix = part
			} else {
				prefix += "/" + part
			}
			info, lerr := root.Lstat(prefix)
			if lerr != nil {
				bad = true
				a.addFinding(FabricaGuardFinding{
					Code: "workspace_mount_missing", Severity: "high", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace mount %q component %q cannot be lstat'd: %v", ref.scope.Path, prefix, lerr),
				})
				break
			}
			if info.Mode()&os.ModeSymlink != 0 {
				bad = true
				a.addFinding(FabricaGuardFinding{
					Code: "symlinked_workspace_mount", Severity: "critical", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace mount %q traverses symlink at component %q", ref.scope.Path, prefix),
				})
				break
			}
			if i == strings.Count(rel, "/") {
				leafInfo = info
			}
		}
		if bad || leafInfo == nil {
			continue
		}
		if leafInfo.Mode().IsRegular() {
			f, oerr := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
			if oerr != nil {
				a.addFinding(FabricaGuardFinding{
					Code: "symlinked_workspace_mount", Severity: "critical", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace file mount %q failed O_NOFOLLOW open: %v", ref.scope.Path, oerr),
				})
				continue
			}
			openedInfo, serr := f.Stat()
			_ = f.Close()
			if serr != nil || !os.SameFile(leafInfo, openedInfo) {
				a.addFinding(FabricaGuardFinding{
					Code: "symlinked_workspace_mount", Severity: "critical", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace file mount %q changed identity between lstat and O_NOFOLLOW open", ref.scope.Path),
				})
				continue
			}
		}
		switch ref.scope.Kind {
		case "file":
			if !leafInfo.Mode().IsRegular() {
				a.addFinding(FabricaGuardFinding{
					Code: "workspace_mount_kind_mismatch", Severity: "high", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace mount %q declared kind=file but is not a regular file", ref.scope.Path),
				})
			}
		case "directory":
			if !leafInfo.IsDir() {
				a.addFinding(FabricaGuardFinding{
					Code: "workspace_mount_kind_mismatch", Severity: "high", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace mount %q declared kind=directory but is not a directory", ref.scope.Path),
				})
			}
		case "repo":
			if !leafInfo.IsDir() {
				a.addFinding(FabricaGuardFinding{
					Code: "workspace_mount_kind_mismatch", Severity: "high", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace mount %q declared kind=repo but is not a directory", ref.scope.Path),
				})
			} else if gitInfo, gerr := root.Lstat(path.Join(rel, ".git")); gerr != nil {
				a.addFinding(FabricaGuardFinding{
					Code: "workspace_mount_kind_mismatch", Severity: "high", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace mount %q declared kind=repo but lacks .git metadata", ref.scope.Path),
				})
			} else if gitInfo.Mode()&os.ModeSymlink != 0 {
				a.addFinding(FabricaGuardFinding{
					Code: "symlinked_workspace_mount", Severity: "critical", Category: "workspace_mount",
					MachineID: ref.machineID, ReservationID: ref.reservationID, Path: ref.scope.Path,
					Detail: fmt.Sprintf("workspace repo mount %q has symlinked .git entry", ref.scope.Path),
				})
			}
		}
		inspected = append(inspected, inspectedMount{ref, leafInfo})
	}
	for i := 0; i < len(inspected); i++ {
		for j := i + 1; j < len(inspected); j++ {
			a1, a2 := inspected[i], inspected[j]
			if a1.ref.scope.Path != a2.ref.scope.Path && (a1.ref.reservationID == a2.ref.reservationID || a1.ref.machineID == a2.ref.machineID) && os.SameFile(a1.info, a2.info) {
				a.addFinding(FabricaGuardFinding{
					Code: "overlapping_workspace_mount", Severity: "critical", Category: "workspace_mount",
					MachineID: firstNonEmpty(a1.ref.machineID, a2.ref.machineID), ReservationID: firstNonEmpty(a1.ref.reservationID, a2.ref.reservationID),
					Path:   a1.ref.scope.Path,
					Detail: fmt.Sprintf("workspace mounts %q and %q refer to the same underlying filesystem object (hardlink/alias)", a1.ref.scope.Path, a2.ref.scope.Path),
				})
			}
		}
	}
	return nil
}

func (a *fabricaGuardAuditor) finalize() FabricaGuardResult {
	slices.SortFunc(a.findings, func(x, y FabricaGuardFinding) int {
		for _, c := range []int{
			cmp.Compare(fabricaGuardSeverityRank(x.Severity), fabricaGuardSeverityRank(y.Severity)),
			cmp.Compare(x.Category, y.Category), cmp.Compare(x.Code, y.Code),
			cmp.Compare(x.ReservationID, y.ReservationID), cmp.Compare(x.CallID, y.CallID),
			cmp.Compare(x.MachineID, y.MachineID), cmp.Compare(x.Path, y.Path), cmp.Compare(x.Detail, y.Detail),
		} {
			if c != 0 {
				return c
			}
		}
		return 0
	})
	a.findings = slices.Compact(a.findings)
	sevs := make([]string, len(a.findings))
	codes := make([]string, len(a.findings))
	for i, f := range a.findings {
		sevs[i], codes[i] = f.Severity, f.Code
	}
	var plan fabricaw5.GuardFinalizePlan
	var hasPlan bool
	if len(sevs) <= 512 {
		if p, perr := fabricaw5.TryPlanFinalizeGuard(sevs, codes, int64(a.policy.MaxFindings)); perr == nil {
			plan, hasPlan = p, true
			a.summary.FindingsTotal = int(p.FindingsTotal)
			a.summary.CriticalCount = int(p.CriticalCount)
			a.summary.HighCount = int(p.HighCount)
			a.summary.WarningCount = int(p.WarningCount)
			a.summary.TruncatedFindings = int(p.TruncatedFindings)
		}
	}
	if !hasPlan {
		for _, f := range a.findings {
			a.summary.FindingsTotal++
			switch f.Severity {
			case "critical":
				a.summary.CriticalCount++
			case "high":
				a.summary.HighCount++
			default:
				a.summary.WarningCount++
			}
		}
		if len(a.findings) > a.policy.MaxFindings {
			a.summary.TruncatedFindings = len(a.findings) - a.policy.MaxFindings
		}
	}
	if len(a.findings) > a.policy.MaxFindings {
		a.findings = a.findings[:a.policy.MaxFindings]
	}
	if a.findings == nil {
		a.findings = []FabricaGuardFinding{}
	}
	slices.SortFunc(a.modelBudgets, func(x, y FabricaModelBudgetStatus) int {
		if c := cmp.Compare(x.ReservationID, y.ReservationID); c != 0 {
			return c
		}
		return cmp.Compare(x.Model, y.Model)
	})
	status := "ok"
	if hasPlan {
		status = plan.Status
	} else if a.summary.CriticalCount > 0 {
		status = "block"
	} else if a.summary.HighCount > 0 {
		status = "hazard"
	} else if a.summary.WarningCount > 0 {
		status = "warn"
	}
	return FabricaGuardResult{
		ScopeKey: a.scopeKey, Status: status, Clean: a.summary.FindingsTotal == 0,
		StateSHA256: a.stateSHA256, SnapshotSHA256: a.snapshotSHA256,
		Summary: a.summary, ModelBudgets: a.modelBudgets, Findings: a.findings,
		Recommendations: a.buildRecommendationsFromPlan(status, plan, hasPlan),
	}
}

func (a *fabricaGuardAuditor) buildRecommendationsFromPlan(status string, plan fabricaw5.GuardFinalizePlan, hasPlan bool) []FabricaGuardRecommendation {
	if len(a.findings) == 0 {
		return nil
	}
	priority, bbKind, intent, silent, steerPrio := "warning", "finding", "fyi", true, 50
	if hasPlan {
		priority, bbKind, intent, silent, steerPrio = plan.Priority, plan.BbKind, plan.Intent, plan.Silent, int(plan.SteerPriority)
	} else if a.summary.CriticalCount > 0 {
		priority, bbKind, intent, silent, steerPrio = "critical", "hazard", "critique", false, 90
	} else if a.summary.HighCount > 0 {
		priority, bbKind, intent, silent, steerPrio = "high", "hazard", "critique", false, 70
	}
	var codes, lines []string
	seenCode := make(map[string]bool)
	for _, f := range a.findings {
		if !seenCode[f.Code] {
			seenCode[f.Code] = true
			codes = append(codes, f.Code)
		}
		if len(lines) < 8 {
			lines = append(lines, fmt.Sprintf("[%s/%s] %s", f.Severity, f.Code, f.Detail))
		}
	}
	if a.summary.FindingsTotal > len(lines) {
		lines = append(lines, fmt.Sprintf("... +%d more finding(s)", a.summary.FindingsTotal-len(lines)))
	}
	title := truncateString(fmt.Sprintf("Fabrica guard %s (%s): %d finding(s) [%s]", status, a.scopeKey, a.summary.FindingsTotal, strings.Join(codes, ", ")), 160)
	body := truncateString(strings.Join(lines, "\n"), fabricaGuardMaxMessageBytes)

	bbArgs := map[string]any{"kind": bbKind, "domain": "fabrica", "title": title, "body": body, "notify_channel": "hazards"}
	setIfNonEmpty(bbArgs, "swarm_id", a.swarmID)
	boardArgs := map[string]any{
		"channel": "hazards", "intent": intent, "silent": silent,
		"text": truncateString(fmt.Sprintf("[fabrica-budget-guard:%s] %s\n%s", status, title, body), fabricaGuardMaxMessageBytes),
	}
	setIfNonEmpty(boardArgs, "swarm_id", a.swarmID)

	recs := []FabricaGuardRecommendation{
		{Tool: "nex_blackboard_put", Channel: "hazards", Priority: priority, Reason: fmt.Sprintf("Record durable Fabrica %s on #hazards blackboard", bbKind), Arguments: bbArgs},
		{Tool: "nex_board_post", Channel: "hazards", Priority: priority, Reason: fmt.Sprintf("Alert swarm #hazards channel on Fabrica audit status=%s", status), Arguments: boardArgs},
	}
	emitSteer := a.summary.CriticalCount > 0 || a.summary.HighCount > 0
	if hasPlan {
		emitSteer = plan.EmitSteer
	}
	if emitSteer {
		var guide []string
		if hasPlan {
			for _, g := range []struct {
				on  bool
				msg string
			}{
				{plan.GuideMounts, "quarantine launch until symlinked/overlapping/unmatched workspace mounts are replaced with clean disjoint mounts"},
				{plan.GuideModels, "block model dispatch and verify exact granted model IDs against host Controls"},
				{plan.GuideFences, "refresh reservation via CheckCurrent before further model calls; reject stale fence tokens"},
				{plan.GuideRetries, "halt blind retries; generate fresh call_id only after confirming no prior provider dispatch"},
				{plan.GuideBounds, "enforce positive conservative pre-call upper bounds on every capped dimension"},
				{plan.GuideHolds, "throttle new model calls and settle outstanding upper-bound holds from trusted provider usage"},
			} {
				if g.on {
					guide = append(guide, g.msg)
				}
			}
			if len(guide) == 0 {
				guide = append(guide, "pause new Fabrica reservations until exported scheduler state invariants are restored")
			}
		} else {
			guide = fabricaGuardSteerGuidance(seenCode)
		}
		steerArgs := map[string]any{
			"action": "set", "directive_id": "fabrica-budget-guard-" + fabricaGuardSlug(a.scopeKey),
			"layer": fabricaGuardDefaultSteerLayer, "op": "replace", "priority": steerPrio, "ttl_turns": fabricaGuardDefaultSteerTTLTurns,
			"content":  truncateString(fmt.Sprintf("Fabrica guard (%s): %s. Findings: %s.", status, strings.Join(guide, "; "), strings.Join(codes, ", ")), fabricaGuardMaxMessageBytes),
			"reason":   truncateString("fabrica-budget-guard findings: "+strings.Join(codes, ", "), 240),
			"selector": map[string]any{"roles": []string{"worker", "operator"}},
		}
		setIfNonEmpty(steerArgs, "swarm_id", a.swarmID)
		recs = append(recs, FabricaGuardRecommendation{
			Tool: "nex_steer", Priority: priority,
			Reason:    "Apply L3 dynamic steering directive to throttle or halt offending Fabrica dispatches",
			Arguments: steerArgs,
		})
	}
	return recs
}

func fabricaGuardSteerGuidance(codes map[string]bool) []string {
	var out []string
	if codes["symlinked_workspace_mount"] || codes["overlapping_workspace_mount"] || codes["workspace_mount_outside_root"] || codes["controls_workspace_mismatch"] {
		out = append(out, "quarantine launch until symlinked/overlapping/unmatched workspace mounts are replaced with clean disjoint mounts")
	}
	if codes["substituted_model_id"] || codes["controls_model_ceiling_exceeded"] || codes["controls_mismatch"] || codes["controls_enforcement_missing"] {
		out = append(out, "block model dispatch and verify exact granted model IDs against host Controls")
	}
	if codes["fence_token_drift"] || codes["call_on_inactive_reservation"] || codes["expired_active_reservation"] {
		out = append(out, "refresh reservation via CheckCurrent before further model calls; reject stale fence tokens")
	}
	if codes["duplicate_call_id_retry"] || codes["conflicting_settlement_retry"] {
		out = append(out, "halt blind retries; generate fresh call_id only after confirming no prior provider dispatch")
	}
	if codes["zero_upper_bound_on_capped_dimension"] || codes["negative_model_bound"] || codes["settlement_exceeds_upper_bound"] {
		out = append(out, "enforce positive conservative pre-call upper bounds on every capped dimension")
	}
	if codes["unsettled_upper_bound_leak"] || codes["model_budget_exceeded"] || codes["model_budget_near_exhaustion"] || codes["credit_budget_exceeded"] || codes["credit_budget_near_exhaustion"] {
		out = append(out, "throttle new model calls and settle outstanding upper-bound holds from trusted provider usage")
	}
	if len(out) == 0 {
		out = append(out, "pause new Fabrica reservations until exported scheduler state invariants are restored")
	}
	return out
}

func fabricaGuardLoadStateBytes(ctx context.Context, client exthelper.SidecarClient, swarmID, wsRoot string, in FabricaGuardInput) ([]byte, int, error) {
	hasRaw, hasB64, hasPath, hasArt := len(bytes.TrimSpace(in.State)) > 0, strings.TrimSpace(in.StateBase64) != "", strings.TrimSpace(in.StatePath) != "", strings.TrimSpace(in.ArtifactTaskName) != ""
	sources := 0
	for _, b := range []bool{hasRaw, hasB64, hasPath, hasArt} {
		if b {
			sources++
		}
	}
	if sources == 0 {
		return nil, 0, nil
	}
	if sources > 1 {
		return nil, 0, errors.New("fabrica-budget-guard: specify at most one of state, state_base64, state_path, or artifact_task_name")
	}
	switch {
	case hasRaw:
		raw := bytes.TrimSpace(in.State)
		if int64(len(raw)) > fabricaGuardMaxStateBytes {
			return nil, 0, fmt.Errorf("fabrica-budget-guard: state exceeds %d byte cap", fabricaGuardMaxStateBytes)
		}
		return bytes.Clone(raw), 0, nil
	case hasB64:
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.StateBase64))
		if err != nil {
			return nil, 0, fmt.Errorf("fabrica-budget-guard: invalid state_base64: %w", err)
		}
		if len(bytes.TrimSpace(decoded)) == 0 {
			return nil, 0, errors.New("fabrica-budget-guard: state_base64 decoded to empty bytes")
		}
		if int64(len(decoded)) > fabricaGuardMaxStateBytes {
			return nil, 0, fmt.Errorf("fabrica-budget-guard: decoded state_base64 exceeds %d byte cap", fabricaGuardMaxStateBytes)
		}
		return decoded, 0, nil
	case hasPath:
		if strings.TrimSpace(wsRoot) == "" {
			return nil, 0, errors.New("fabrica-budget-guard: state_path requires workspace_root")
		}
		raw, err := fabricaGuardReadScopedFile(wsRoot, in.StatePath, fabricaGuardMaxStateBytes)
		if err != nil {
			return nil, 0, fmt.Errorf("fabrica-budget-guard: read state_path: %w", err)
		}
		return raw, 0, nil
	default:
		raw, calls, err := readVerifiedMCPArtifact(ctx, client, swarmID, strings.TrimSpace(in.ArtifactTaskName), strings.TrimSpace(in.ArtifactSlot))
		if err != nil {
			return nil, calls, fmt.Errorf("fabrica-budget-guard: read artifact state: %w", err)
		}
		if int64(len(raw)) > fabricaGuardMaxStateBytes {
			return nil, calls, fmt.Errorf("fabrica-budget-guard: artifact state exceeds %d byte cap", fabricaGuardMaxStateBytes)
		}
		return raw, calls, nil
	}
}

// fabricaGuardReadScopedFile performs strictly read-only, symlink-free file reading
// confined inside baseDir via os.OpenRoot + component Lstat + O_NOFOLLOW + os.SameFile.
func fabricaGuardReadScopedFile(baseDir, targetPath string, maxBytes int64) ([]byte, error) {
	base, p := strings.TrimSpace(baseDir), strings.TrimSpace(targetPath)
	if base == "" || p == "" || strings.IndexByte(p, 0) >= 0 {
		return nil, errors.New("invalid base dir or file path")
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace root: %w", err)
	}
	evalBase := absBase
	if resolved, rerr := filepath.EvalSymlinks(absBase); rerr == nil {
		evalBase = resolved
	}
	var rel string
	if filepath.IsAbs(p) {
		var ok bool
		if rel, ok = fabricaGuardRelWithinRoot(absBase, evalBase, p, false); !ok {
			return nil, fmt.Errorf("path %q escapes workspace root", targetPath)
		}
	} else {
		clean := filepath.Clean(p)
		if !filepath.IsLocal(clean) {
			return nil, fmt.Errorf("path %q escapes workspace root", targetPath)
		}
		rel = filepath.ToSlash(clean)
	}
	if !fs.ValidPath(rel) || rel == "." {
		return nil, fmt.Errorf("invalid relative path %q", targetPath)
	}
	root, err := os.OpenRoot(absBase)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	defer root.Close()

	parts := strings.Split(rel, "/")
	prefix := ""
	var leafInfo fs.FileInfo
	for i, part := range parts {
		if prefix == "" {
			prefix = part
		} else {
			prefix += "/" + part
		}
		info, lerr := root.Lstat(prefix)
		if lerr != nil {
			return nil, fmt.Errorf("lstat %q: %w", prefix, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlink not permitted at %q", prefix)
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return nil, fmt.Errorf("non-directory parent at %q", prefix)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("path %q is not a regular file", targetPath)
		}
		if info.Size() > maxBytes {
			return nil, fmt.Errorf("file %q exceeds %d byte cap", targetPath, maxBytes)
		}
		leafInfo = info
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", targetPath, err)
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened %q: %w", targetPath, err)
	}
	if !os.SameFile(leafInfo, openedInfo) || !openedInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("file %q changed identity while opening", targetPath)
	}
	if openedInfo.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d byte cap", targetPath, maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", targetPath, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d byte cap", targetPath, maxBytes)
	}
	return raw, nil
}

func fabricaGuardDecodeOuter(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('{') {
		return errors.New("payload must be a JSON object")
	}
	if err := fabricaGuardValidateOuterValue(dec, tok, 0, ""); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func fabricaGuardValidateOuterValue(dec *json.Decoder, tok json.Token, depth int, parentKey string) error {
	if depth > fabricaGuardMaxJSONDepth {
		return fmt.Errorf("JSON nesting exceeds %d levels", fabricaGuardMaxJSONDepth)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]bool)
		isMapObj := depth == 1 && parentKey == "expected_fences"
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("object key must be a string")
			}
			if isMapObj {
				if seen[key] {
					return fmt.Errorf("duplicate key %q in %s", key, parentKey)
				}
				seen[key] = true
			} else {
				lower := strings.ToLower(key)
				if key != lower || seen[lower] {
					return fmt.Errorf("duplicate or non-lowercase JSON key %q", key)
				}
				seen[lower] = true
			}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if depth == 0 && (key == "state" || key == "snapshot" || key == "grants" || key == "controls" || key == "requests") {
				if err := skipJSONValue(dec, vt, depth+1); err != nil {
					return err
				}
				continue
			}
			if err := fabricaGuardValidateOuterValue(dec, vt, depth+1, key); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := fabricaGuardValidateOuterValue(dec, vt, depth+1, parentKey); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

func fabricaGuardScanRawJSON(data []byte, rootLabel string, startInGrants bool) ([]FabricaGuardFinding, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	var findings []FabricaGuardFinding
	if err := fabricaGuardScanValue(dec, tok, 0, rootLabel, startInGrants, false, &findings); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON")
	}
	return findings, nil
}

func fabricaGuardScanValue(dec *json.Decoder, tok json.Token, depth int, curPath string, inGrants, inModelCalls bool, findings *[]FabricaGuardFinding) error {
	if depth > fabricaGuardMaxJSONDepth {
		return fmt.Errorf("JSON nesting exceeds %d levels", fabricaGuardMaxJSONDepth)
	}
	if tok == nil {
		if inGrants {
			*findings = append(*findings, FabricaGuardFinding{
				Code: "null_grants_contract", Severity: "critical", Category: "grants",
				FabricaError: fabrica.ErrorCode(fabrica.ErrInvalidRequest),
				Detail:       fmt.Sprintf("explicit null inside strict grants at %s (use explicit limits instead of null)", curPath),
			})
		}
		return nil
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seenExact, seenLower := make(map[string]bool), make(map[string]bool)
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("object key must be a string")
			}
			lower := strings.ToLower(key)
			childInGrants, childInModelCalls := inGrants || lower == "grants", lower == "model_calls"
			if inModelCalls {
				if seenExact[key] {
					*findings = append(*findings, FabricaGuardFinding{
						Code: "duplicate_call_id_retry", Severity: "critical", Category: "model_gate",
						FabricaError: fabrica.ErrorCode(fabrica.ErrRequestConflict), CallID: key,
						Detail: fmt.Sprintf("duplicate call_id %q in JSON %s", key, curPath),
					})
				}
			} else if childInGrants && seenLower[lower] {
				*findings = append(*findings, FabricaGuardFinding{
					Code: "duplicate_grant_field", Severity: "critical", Category: "grants",
					FabricaError: fabrica.ErrorCode(fabrica.ErrInvalidRequest),
					Detail:       fmt.Sprintf("duplicate or case-variant grant field %q at %s", key, curPath),
				})
			} else if seenExact[key] {
				*findings = append(*findings, FabricaGuardFinding{
					Code: "duplicate_json_key", Severity: "critical", Category: "state",
					FabricaError: fabrica.ErrorCode(fabrica.ErrCorruptState),
					Detail:       fmt.Sprintf("duplicate JSON key %q at %s", key, curPath),
				})
			}
			seenExact[key], seenLower[lower] = true, true
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := fabricaGuardScanValue(dec, vt, depth+1, curPath+"."+key, childInGrants, childInModelCalls, findings); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for idx := 0; dec.More(); idx++ {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := fabricaGuardScanValue(dec, vt, depth+1, fmt.Sprintf("%s[%d]", curPath, idx), inGrants, false, findings); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

func fabricaGuardStrictUnmarshal(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func fabricaGuardNormalizePolicy(p FabricaGuardPolicy) FabricaGuardPolicy {
	out, err := fabricaw5.TryNormalizePolicy(fabricaw5.GuardPolicyRec{
		BudgetWarnPct:                   p.BudgetWarnPct,
		BudgetHardPct:                   p.BudgetHardPct,
		UnsettledHoldWarnRatio:          p.UnsettledHoldWarnRatio,
		UnsettledHoldHighRatio:          p.UnsettledHoldHighRatio,
		MaxUnsettledCallsPerReservation: int64(p.MaxUnsettledCallsPerReservation),
		MaxUnsettledHoldAgeSeconds:      p.MaxUnsettledHoldAgeSeconds,
		ReportAllUnsettledHolds:         p.ReportAllUnsettledHolds,
		MaxFindings:                     int64(p.MaxFindings),
	})
	if err != nil {
		return p
	}
	return FabricaGuardPolicy{
		BudgetWarnPct:                   out.BudgetWarnPct,
		BudgetHardPct:                   out.BudgetHardPct,
		UnsettledHoldWarnRatio:          out.UnsettledHoldWarnRatio,
		UnsettledHoldHighRatio:          out.UnsettledHoldHighRatio,
		MaxUnsettledCallsPerReservation: int(out.MaxUnsettledCallsPerReservation),
		MaxUnsettledHoldAgeSeconds:      out.MaxUnsettledHoldAgeSeconds,
		ReportAllUnsettledHolds:         out.ReportAllUnsettledHolds,
		MaxFindings:                     int(out.MaxFindings),
	}
}

func fabricaGuardSortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func fabricaGuardValidGrantID(v string) bool {
	val, empty, tooLong, validUTF8 := fgStrMeta(v, 512)
	if !tooLong {
		ok, err := fabricaw5.TryValidGrantId(val, empty, false, validUTF8)
		return err == nil && ok
	}
	return v != "" && validUTF8 && !strings.ContainsAny(v, "*?[]") &&
		strings.IndexFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func fabricaGuardValidPOSIXMountPath(p string) bool {
	val, empty, tooLong, validUTF8 := fgStrMeta(p, 1024)
	if !tooLong {
		ok, err := fabricaw5.TryValidPosixMountPath(val, empty, false, validUTF8)
		return err == nil && ok
	}
	return path.IsAbs(p) && p != "/" && path.Clean(p) == p && strings.TrimSpace(p) == p &&
		validUTF8 && !strings.ContainsAny(p, "*?[]\\") && strings.IndexFunc(p, unicode.IsControl) < 0
}

func fabricaGuardPathsOverlap(a, b string) bool {
	ca, cb := path.Clean(a), path.Clean(b)
	if len(ca) <= 1024 && len(cb) <= 1024 && utf8.ValidString(ca) && utf8.ValidString(cb) {
		ok, err := fabricaw5.TryPathsOverlap(ca, cb)
		if err == nil {
			return ok
		}
	}
	return ca == cb || strings.HasPrefix(ca, cb+"/") || strings.HasPrefix(cb, ca+"/")
}

// fabricaGuardRelWithinRoot returns targetPath relative to the root. allowRoot
// permits the root itself (".") for directory/repo mount inspection; file reads
// must never resolve to the root directory.
func fabricaGuardRelWithinRoot(absRoot, evalRoot, targetPath string, allowRoot bool) (string, bool) {
	cleanTarget := filepath.Clean(targetPath)
	for _, rootCand := range []string{absRoot, evalRoot} {
		if rootCand == "" {
			continue
		}
		rel, err := filepath.Rel(rootCand, cleanTarget)
		if err != nil {
			continue
		}
		if rel == "." {
			if allowRoot {
				return ".", true
			}
			continue
		}
		if filepath.IsLocal(rel) {
			if relSlash := filepath.ToSlash(rel); fs.ValidPath(relSlash) {
				return relSlash, true
			}
		}
	}
	return "", false
}

// fabricaGuardCountersReconcile reports used+free==total with non-negative
// operands, using overflow-checked addition against crafted MaxInt64 counters.
func fabricaGuardCountersReconcile(used, free, total int64) bool {
	ok, err := fabricaw5.TryCountersReconcile(used, free, total)
	return err == nil && ok
}

func fabricaGuardCheckedAddInt64(a, b int64) (int64, bool) {
	res, err := fabricaw5.TryCheckedAddI64(a, b)
	if err != nil {
		return 0, false
	}
	return res.Value, res.Ok
}

func fabricaGuardModelSubstitutionHint(got string, granted []string) string {
	lowerGot := strings.ToLower(got)
	for _, m := range granted {
		if strings.EqualFold(m, got) {
			return fmt.Sprintf(" (case-variant substitution of granted model %q)", m)
		}
		if idx := strings.LastIndex(m, "/"); idx >= 0 && m[idx+1:] == got {
			return fmt.Sprintf(" (unqualified alias substitution of granted model %q)", m)
		}
		if lowerGot != "" && strings.Contains(strings.ToLower(m), lowerGot) {
			return fmt.Sprintf(" (possible alias substitution of granted model %q)", m)
		}
	}
	if len(granted) == 0 {
		return " (empty model grant denies all models)"
	}
	return fmt.Sprintf(" (granted: %s)", strings.Join(granted, ", "))
}

func fabricaGuardSeverityRank(sev string) int {
	val, _, tooLong, validUTF8 := fgStrMeta(sev, 32)
	if tooLong || !validUTF8 {
		return 2
	}
	r, err := fabricaw5.TrySeverityRank(val)
	if err != nil {
		return 2
	}
	return int(r)
}

func fabricaGuardSlug(s string) string {
	tr := strings.ToLower(strings.TrimSpace(s))
	val, _, tooLong, validUTF8 := fgStrMeta(tr, 256)
	if !tooLong && validUTF8 {
		res, err := fabricaw5.TrySlugify(val)
		if err == nil && res.F0 {
			return res.F1
		}
	}
	var b strings.Builder
	for _, r := range tr {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else if b.Len() > 0 {
			b.WriteByte('-')
		}
		if b.Len() >= 40 {
			break
		}
	}
	if out := strings.Trim(b.String(), "-"); out != "" {
		return out
	}
	return "default"
}
