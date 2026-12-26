package helpers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/fabrica"
	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func fgTestClock() *fabrica.ManualClock {
	return fabrica.NewManualClock(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
}

func fgStrictInventoryAndRequest(wsRoot string) (fabrica.Inventory, fabrica.ReserveRequest) {
	projDir := "/workspace/project"
	resDir := "/workspace/results"
	inFile := "/workspace/input.json"
	buildDir := "/workspace/results/build"
	if wsRoot != "" {
		projDir = filepath.ToSlash(filepath.Join(wsRoot, "project"))
		resDir = filepath.ToSlash(filepath.Join(wsRoot, "results"))
		inFile = filepath.ToSlash(filepath.Join(wsRoot, "input.json"))
		buildDir = filepath.ToSlash(filepath.Join(wsRoot, "results", "build"))
	}
	inv := fabrica.Inventory{
		TotalBudget:  100000,
		OwnerBudgets: map[string]int64{"builder": 50000},
		Machines: []fabrica.Machine{
			{
				ID:        "isolated-builder",
				CPUMilli:  8000,
				MemoryMiB: 16384,
				Cost:      fabrica.CostModel{BasePerSec: 1, CPUCorePerSec: 1},
				Controls: &fabrica.Controls{
					CPU:                true,
					Memory:             true,
					ModelGate:          true,
					WorkspaceIsolation: true,
					Models: []fabrica.ModelLimit{
						{Model: "provider/model-v1", MaxTokens: 50000, MaxSpendMicros: 1000000},
						{Model: "local/model-v2", MaxTokens: 100000},
					},
					Workspace: []fabrica.WorkspaceScope{
						{Kind: "repo", Path: projDir, Access: "read"},
						{Kind: "directory", Path: resDir, Access: "read_write"},
						{Kind: "file", Path: inFile, Access: "read"},
					},
				},
			},
		},
	}
	req := fabrica.ReserveRequest{
		RequestID:       "bounded-build-1",
		Owner:           "builder",
		CPUMilli:        2000,
		MemoryMiB:       4096,
		DurationSeconds: 300,
		Grants: &fabrica.Grants{
			Models: []fabrica.ModelLimit{
				{Model: "provider/model-v1", MaxTokens: 20000, MaxSpendMicros: 250000},
				{Model: "local/model-v2", MaxTokens: 30000},
			},
			Workspace: []fabrica.WorkspaceScope{
				{Kind: "repo", Path: projDir, Access: "read"},
				{Kind: "file", Path: inFile, Access: "read"},
				{Kind: "directory", Path: buildDir, Access: "read_write"},
			},
		},
	}
	return inv, req
}

func fgFindingCodes(res FabricaGuardResult) map[string]FabricaGuardFinding {
	out := make(map[string]FabricaGuardFinding, len(res.Findings))
	for _, f := range res.Findings {
		if _, exists := out[f.Code]; !exists {
			out[f.Code] = f
		}
	}
	return out
}

func TestFabricaGuard_EmptyTurnProtocolAndManifestConformance(t *testing.T) {
	eng := NewFabricaGuardEngine()
	check(t, eng.Name() == "fabrica-budget-guard", "name=%q", eng.Name())
	check(t, !slices.Contains(eng.Capabilities(), "nex_witness_review"), "must not advertise witness review capability: %v", eng.Capabilities())

	// Empty `{}` payload, empty raw payload, and sidecar wake payload must all succeed with ok:true.
	for _, payload := range []json.RawMessage{json.RawMessage(`{}`), nil, json.RawMessage(`{"fetch_from_sidecar":true}`)} {
		resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{SwarmID: "swm-fg"}, exthelper.TurnRequest{Payload: payload})
		res := resp.Data.(FabricaGuardResult)
		check(t, resp.Action == "ok" && res.Clean && res.Idle && len(res.Findings) == 0 && resp.MCPCalls == 0, "empty turn failed: resp=%+v res=%+v", resp, res)
	}

	// Mirror extcheck/cli.go NDJSON stream for a non-witness zero-token helper.
	secretTok := "exec-secret-token-never-echo-987654321"
	env := exthelper.ExecAuthEnvelope{
		Version:    1,
		SwarmID:    "swm-cli-check",
		MemberName: "candidate",
		Role:       "operator",
		PublicID:   strings.Repeat("a", 64),
		SidecarURL: "http://127.0.0.1:41999",
		ExecToken:  secretTok,
		ExpiresAt:  time.Now().Add(time.Hour).UTC(),
	}
	var inBuf bytes.Buffer
	inBuf.WriteString("{\n")
	enc := json.NewEncoder(&inBuf)
	for _, msg := range []exthelper.IncomingMessage{
		{ID: "p", Type: "ping"},
		{ID: "bad", Type: "init", ExecAuth: &exthelper.ExecAuthEnvelope{}},
		{ID: "i", Type: "init", ExecAuth: &env},
		{ID: "r", Type: "refresh_token", ExecToken: secretTok},
		{ID: "u", Type: "unknown"},
		{ID: "t", Type: "turn", Payload: json.RawMessage(`{}`)},
		{ID: "s", Type: "shutdown"},
	} {
		check(t, enc.Encode(msg) == nil, "encode incoming frame")
	}

	var outBuf bytes.Buffer
	runner := exthelper.NewRunner(NewFabricaGuardEngine())
	check(t, runner.Serve(context.Background(), &inBuf, &outBuf) == nil, "runner.Serve")
	check(t, !bytes.Contains(outBuf.Bytes(), []byte(secretTok)), "helper echoed exec_token on stdout")

	wantFrames := []struct {
		id, typ string
		ok      bool
	}{
		{"", "error", false},
		{"p", "pong", true},
		{"bad", "init_ack", false},
		{"i", "init_ack", true},
		{"r", "refresh_token_ack", true},
		{"u", "error", false},
		{"t", "turn_result", true},
		{"s", "shutdown_ack", true},
	}
	scan := bufio.NewScanner(bytes.NewReader(outBuf.Bytes()))
	for i, want := range wantFrames {
		check(t, scan.Scan(), "missing stdout frame %d", i+1)
		got := exthelper.OutgoingMessage{OK: !want.ok}
		check(t, json.Unmarshal(scan.Bytes(), &got) == nil, "decode frame %d", i+1)
		check(t, got.ID == want.id && got.Type == want.typ && got.OK == want.ok && got.ZeroLLMTokens && got.Agent == "fabrica-budget-guard" && (got.Error == "") == want.ok,
			"frame %d mismatch: got=%+v want=%+v", i+1, got, want)
	}
	check(t, !scan.Scan() && scan.Err() == nil, "unexpected extra stdout frames")

	// Verify agent.json matches throughput-pacer-daemon non-witness schema & operator role.
	rawAgent, err := os.ReadFile(filepath.Join("..", "packages", "fabrica-budget-guard", "agents", "fabrica-budget-guard", "agent.json"))
	check(t, err == nil, "read agent.json: %v", err)
	var manifest struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		MainAgent   bool   `json:"main_agent"`
		Subagent    bool   `json:"subagent"`
		Hidden      bool   `json:"hidden"`
		DefaultRole string `json:"default_role"`
		CommandSpec *struct {
			Command        string            `json:"command"`
			Binary         string            `json:"binary"`
			Args           []string          `json:"args"`
			Env            map[string]string `json:"env"`
			WorkDir        string            `json:"work_dir"`
			Protocol       string            `json:"protocol"`
			TimeoutSeconds int               `json:"timeout_seconds"`
		} `json:"command_spec"`
	}
	check(t, json.Unmarshal(rawAgent, &manifest) == nil, "parse agent.json")
	check(t, manifest.Name == "fabrica-budget-guard" && manifest.Description != "" && !manifest.MainAgent && manifest.Subagent && manifest.Hidden && manifest.DefaultRole == "operator",
		"unexpected manifest metadata: %+v", manifest)
	check(t, manifest.CommandSpec != nil && manifest.CommandSpec.Command == "bin/nectere-fabrica-guard" &&
		manifest.CommandSpec.Binary == "" && len(manifest.CommandSpec.Args) == 0 && len(manifest.CommandSpec.Env) == 0 &&
		manifest.CommandSpec.WorkDir == "" && manifest.CommandSpec.Protocol == "" && manifest.CommandSpec.TimeoutSeconds == 0,
		"unexpected command_spec: %+v", manifest.CommandSpec)
}

func TestFabricaGuard_CleanStateSnapshotSourcesAndReadOnlyInvariant(t *testing.T) {
	clock := fgTestClock()
	inv, req := fgStrictInventoryAndRequest("")
	sched, err := fabrica.NewScheduler(inv, fabrica.WithClock(clock))
	check(t, err == nil, "NewScheduler: %v", err)
	res, err := sched.Reserve(req)
	check(t, err == nil, "Reserve: %v", err)
	check(t, sched.ReserveModelCall(res.ID, res.FenceToken, "call-1", "provider/model-v1", fabrica.ModelUsage{Tokens: 2000, SpendMicros: 20000}) == nil, "ReserveModelCall")
	check(t, sched.SettleModelCall(res.ID, res.FenceToken, "call-1", fabrica.ModelUsage{Tokens: 1200, SpendMicros: 11000}) == nil, "SettleModelCall")
	// Token-only capped model with zero spend upper bound must pass cleanly.
	check(t, sched.ReserveModelCall(res.ID, res.FenceToken, "call-local", "local/model-v2", fabrica.ModelUsage{Tokens: 5000, SpendMicros: 0}) == nil, "ReserveModelCall local")
	check(t, sched.SettleModelCall(res.ID, res.FenceToken, "call-local", fabrica.ModelUsage{Tokens: 3000, SpendMicros: 0}) == nil, "SettleModelCall local")

	stateBytes := mustJSON(t, sched.ExportState())
	snapBytes := mustJSON(t, sched.Snapshot())

	wsDir := t.TempDir()
	stateFile := filepath.Join(wsDir, "fabrica-state.json")
	check(t, os.WriteFile(stateFile, stateBytes, 0o600) == nil, "write state file")

	eng := NewFabricaGuardEngine()
	eng.now = clock.Now
	cli := &mockSidecarClient{
		mcpHandler: func(tool string, _ map[string]any) (*exthelper.MCPCallResult, error) {
			if tool == "nex_artifact_read" {
				return &exthelper.MCPCallResult{
					StructuredContent: map[string]any{
						"content":   string(stateBytes),
						"digest":    sha256Hex(stateBytes),
						"truncated": false,
					},
				}, nil
			}
			t.Fatalf("unexpected MCP call on clean audit: %s", tool)
			return nil, nil
		},
	}

	inputs := []struct {
		name      string
		in        FabricaGuardInput
		wantCalls int
	}{
		{"inline_state_and_snapshot", FabricaGuardInput{State: stateBytes, Snapshot: snapBytes, ExpectedFences: map[string]uint64{res.ID: res.FenceToken}, Notify: true}, 0},
		{"base64_state", FabricaGuardInput{StateBase64: base64.StdEncoding.EncodeToString(stateBytes), Notify: true}, 0},
		{"scoped_state_path", FabricaGuardInput{StatePath: "fabrica-state.json", Notify: true}, 0},
		{"verified_artifact", FabricaGuardInput{ArtifactTaskName: "export_state", Notify: true}, 1},
	}
	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			resp := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-fg", WorkspaceRoot: wsDir}, exthelper.TurnRequest{
				Payload: mustJSON(t, tc.in),
			})
			out := resp.Data.(FabricaGuardResult)
			check(t, resp.Action == "ok" && out.Clean && len(out.Findings) == 0 && len(out.Recommendations) == 0 && resp.MCPCalls == tc.wantCalls,
				"%s: resp=%+v out=%+v", tc.name, resp, out)
			check(t, out.StateSHA256 == sha256Hex(stateBytes), "state sha mismatch")
			check(t, out.Summary.ReservationsAudited == 1 && out.Summary.StrictGrantReservations == 1 && out.Summary.ModelCallsAudited == 2 && out.Summary.UnsettledCalls == 0,
				"unexpected summary: %+v", out.Summary)
			check(t, len(out.ModelBudgets) == 2, "expected 2 model budget entries, got %+v", out.ModelBudgets)
		})
	}

	// Strictly read-only: state file untouched and no .lock file created by Store.
	afterBytes, err := os.ReadFile(stateFile)
	check(t, err == nil && bytes.Equal(afterBytes, stateBytes), "state file modified")
	_, lockErr := os.Lstat(stateFile + ".lock")
	check(t, os.IsNotExist(lockErr), "read-only guard must never create .lock file")
}

func TestFabricaGuard_StrictGrantsControlsAndCandidateRequests(t *testing.T) {
	clock := fgTestClock()
	inv, req := fgStrictInventoryAndRequest("")
	sched, err := fabrica.NewScheduler(inv, fabrica.WithClock(clock))
	check(t, err == nil, "NewScheduler")
	res, err := sched.Reserve(req)
	check(t, err == nil, "Reserve")
	st := sched.ExportState()

	// Tamper controls: disable CPU + raise reservation model ceiling + widen workspace access to read_write on read-only control.
	st.Inventory.Machines[0].Controls.CPU = false
	st.Inventory.Machines[0].Controls.Models[0].MaxTokens = 10000 // below reservation's 20000
	st.Reservations[0].Grants.Workspace[0].Access = "read_write"  // control has read-only repo
	// Also add a second machine with enforcement flags false despite declared scopes.
	st.Inventory.Machines = append(st.Inventory.Machines, fabrica.Machine{
		ID:        "weak-host",
		CPUMilli:  4000,
		MemoryMiB: 8192,
		Controls: &fabrica.Controls{
			ModelGate:          false,
			WorkspaceIsolation: false,
			Models:             []fabrica.ModelLimit{{Model: "*", MaxTokens: 0, MaxSpendMicros: 0}},
			Workspace:          []fabrica.WorkspaceScope{{Kind: "bogus", Path: "relative/bad", Access: "write"}},
		},
	})

	eng := NewFabricaGuardEngine()
	eng.now = clock.Now
	resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{
			State: mustJSON(t, st),
			Requests: []json.RawMessage{
				json.RawMessage(`{"request_id":"null-grants","owner":"builder","cpu_milli":1000,"duration_seconds":60,"grants":null}`),
				json.RawMessage(`{"request_id":"dup-cap","owner":"builder","cpu_milli":1000,"duration_seconds":60,"grants":{"models":[{"model":"provider/model-v1","max_tokens":10,"max_tokens":99999}]}}`),
			},
		}),
	})
	out := resp.Data.(FabricaGuardResult)
	codes := fgFindingCodes(out)
	check(t, resp.Action == "block" && !out.Clean, "expected block, got %+v", out)
	for _, want := range []string{
		"controls_mismatch",
		"controls_model_ceiling_exceeded",
		"controls_workspace_mismatch",
		"controls_enforcement_missing",
		"invalid_model_limit",
		"invalid_workspace_scope",
		"null_grants_contract",
		"duplicate_grant_field",
		"invalid_strict_grant_request",
		"state_restore_rejected",
	} {
		_, ok := codes[want]
		check(t, ok, "missing expected finding code %q; got codes=%v", want, fabricaGuardSortedKeys(codes))
	}

	// Verify standalone grants + controls mismatch and candidate placement check against valid state.
	cleanState := sched.ExportState()
	unplaceableReq := req.Clone()
	unplaceableReq.RequestID = "req-over-ceiling"
	unplaceableReq.Grants.Models[0].MaxTokens = 999999
	resp2 := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{
			State:    mustJSON(t, cleanState),
			Grants:   json.RawMessage(`{"models":[{"model":"provider/model-v1","max_tokens":100},{"model":"provider/model-v1","max_tokens":200}]}`),
			Controls: mustJSON(t, inv.Machines[0].Controls),
			Requests: []json.RawMessage{mustJSON(t, unplaceableReq)},
		}),
	})
	out2 := resp2.Data.(FabricaGuardResult)
	codes2 := fgFindingCodes(out2)
	check(t, resp2.Action == "block", "expected block on duplicate model limit + unplaceable request")
	_, hasDup := codes2["duplicate_model_limit"]
	_, hasBlocked := codes2["request_placement_blocked"]
	check(t, hasDup && hasBlocked, "expected duplicate_model_limit and request_placement_blocked; got %v", fabricaGuardSortedKeys(codes2))
	_ = res
}

func TestFabricaGuard_ModelCallHoldsLeaksBoundsDuplicatesFenceAndSubstitutions(t *testing.T) {
	clock := fgTestClock()
	inv, req := fgStrictInventoryAndRequest("")
	sched, err := fabrica.NewScheduler(inv, fabrica.WithClock(clock))
	check(t, err == nil, "NewScheduler")
	res, err := sched.Reserve(req)
	check(t, err == nil, "Reserve")
	// Add a capacity-only reservation too.
	capReq := req.Clone()
	capReq.RequestID = "cap-only"
	capReq.Grants = nil
	capRes, err := sched.Reserve(capReq)
	check(t, err == nil, "Reserve cap-only")

	// Reserve one settled call and one large unsettled hold (85% of token cap -> high unsettled_upper_bound_leak).
	check(t, sched.ReserveModelCall(res.ID, res.FenceToken, "settled-1", "provider/model-v1", fabrica.ModelUsage{Tokens: 1000, SpendMicros: 10000}) == nil, "reserve settled-1")
	check(t, sched.SettleModelCall(res.ID, res.FenceToken, "settled-1", fabrica.ModelUsage{Tokens: 400, SpendMicros: 4000}) == nil, "settle settled-1")
	check(t, sched.ReserveModelCall(res.ID, res.FenceToken, "held-big", "provider/model-v1", fabrica.ModelUsage{Tokens: 17000, SpendMicros: 210000}) == nil, "reserve held-big")

	st := sched.ExportState()
	eng := NewFabricaGuardEngine()
	eng.now = clock.Now

	// 1. Audit active state with call_events exercising duplicate callID, fence drift, substituted model, zero upper bound, conflicting settlement, and stale hold age.
	resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{
			State:          mustJSON(t, st),
			ExpectedFences: map[string]uint64{res.ID: res.FenceToken + 99},
			CallEvents: []FabricaCallEvent{
				{Operation: "reserve", ReservationID: res.ID, FenceToken: res.FenceToken, CallID: "held-big", Model: "provider/model-v1", Upper: fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}},
				{Operation: "reserve", ReservationID: res.ID, FenceToken: res.FenceToken + 1, CallID: "stale-fence", Model: "provider/model-v1", Upper: fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}},
				{Operation: "reserve", ReservationID: res.ID, FenceToken: res.FenceToken, CallID: "sub-alias", Model: "model-v1", Upper: fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}},
				{Operation: "reserve", ReservationID: res.ID, FenceToken: res.FenceToken, CallID: "sub-case", Model: "Provider/Model-V1", Upper: fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}},
				{Operation: "reserve", ReservationID: capRes.ID, FenceToken: capRes.FenceToken, CallID: "cap-call", Model: "provider/model-v1", Upper: fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}},
				{Operation: "reserve", ReservationID: res.ID, FenceToken: res.FenceToken, CallID: "zero-spend", Model: "provider/model-v1", Upper: fabrica.ModelUsage{Tokens: 100, SpendMicros: 0}},
				{Operation: "reserve", ReservationID: res.ID, FenceToken: res.FenceToken, CallID: "zero-tokens", Model: "provider/model-v1", Upper: fabrica.ModelUsage{Tokens: 0, SpendMicros: 100}},
				{Operation: "settle", ReservationID: res.ID, FenceToken: res.FenceToken, CallID: "settled-1", Actual: fabrica.ModelUsage{Tokens: 400, SpendMicros: 4000}}, // identical retry: safe
				{Operation: "settle", ReservationID: res.ID, FenceToken: res.FenceToken, CallID: "settled-1", Actual: fabrica.ModelUsage{Tokens: 1, SpendMicros: 1}},      // conflicting retry: critical
				{Operation: "settle", ReservationID: res.ID, FenceToken: res.FenceToken, CallID: "held-big", Model: "local/model-v2", Actual: fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}},
				{Operation: "reserve", ReservationID: res.ID, FenceToken: res.FenceToken, CallID: "aged-hold", Model: "local/model-v2", Upper: fabrica.ModelUsage{Tokens: 100, SpendMicros: 0}, StartedAtUTC: clock.Now().Add(-5 * time.Minute).Format(time.RFC3339)},
			},
		}),
	})
	out := resp.Data.(FabricaGuardResult)
	codes := fgFindingCodes(out)
	check(t, resp.Action == "block" && out.Summary.UnsettledCalls == 1 && out.Summary.UnsettledTokensHeld == 17000, "unexpected result: %+v", out.Summary)
	for _, want := range []string{
		"unsettled_upper_bound_leak",
		"duplicate_call_id_retry",
		"fence_token_drift",
		"substituted_model_id",
		"zero_upper_bound_on_capped_dimension",
		"conflicting_settlement_retry",
	} {
		_, ok := codes[want]
		check(t, ok, "missing finding %q; got %v", want, fabricaGuardSortedKeys(codes))
	}

	// 2. Audit mutated exported state containing corrupt ModelCalls directly (zero bound, substituted model, settlement > upper, unsettled actual != 0, duplicate raw JSON call_id, and released lease with unsettled leak).
	mut := sched.ExportState()
	nowReleased := clock.Now()
	mut.Reservations[0].Status = fabrica.StatusReleased
	mut.Reservations[0].ReleasedAt = &nowReleased
	mut.Reservations[0].ModelCalls["zero-bound-state"] = fabrica.ModelCall{Model: "provider/model-v1", Upper: fabrica.ModelUsage{Tokens: 50, SpendMicros: 0}}
	mut.Reservations[0].ModelCalls["sub-model-state"] = fabrica.ModelCall{Model: "rogue/model", Upper: fabrica.ModelUsage{Tokens: 50, SpendMicros: 50}}
	mut.Reservations[0].ModelCalls["bad-settle"] = fabrica.ModelCall{Model: "provider/model-v1", Upper: fabrica.ModelUsage{Tokens: 50, SpendMicros: 50}, Settled: true, Actual: fabrica.ModelUsage{Tokens: 99, SpendMicros: 50}}
	mut.Reservations[0].ModelCalls["unsettled-actual"] = fabrica.ModelCall{Model: "provider/model-v1", Upper: fabrica.ModelUsage{Tokens: 50, SpendMicros: 50}, Settled: false, Actual: fabrica.ModelUsage{Tokens: 10, SpendMicros: 10}}
	mut.Reservations[0].ModelCalls["overflow-call"] = fabrica.ModelCall{Model: "provider/model-v1", Upper: fabrica.ModelUsage{Tokens: math.MaxInt64, SpendMicros: 1}}

	// Inject duplicate JSON key inside model_calls raw JSON.
	rawMut := string(mustJSON(t, mut))
	rawMut = strings.Replace(rawMut, `"held-big":{`, `"dup-json":{"model":"provider/model-v1","upper":{"tokens":1,"spend_micros":1},"settled":false,"actual":{"tokens":0,"spend_micros":0}},"dup-json":{"model":"provider/model-v1","upper":{"tokens":1,"spend_micros":1},"settled":false,"actual":{"tokens":0,"spend_micros":0}},"held-big":{`, 1)

	resp2 := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{State: json.RawMessage(rawMut)}),
	})
	codes2 := fgFindingCodes(resp2.Data.(FabricaGuardResult))
	for _, want := range []string{
		"duplicate_call_id_retry",
		"zero_upper_bound_on_capped_dimension",
		"substituted_model_id",
		"settlement_exceeds_upper_bound",
		"unsettled_call_has_actual_usage",
		"unsettled_upper_bound_leak",
		"model_budget_overflow",
	} {
		_, ok := codes2[want]
		check(t, ok, "missing state finding %q; got %v", want, fabricaGuardSortedKeys(codes2))
	}
}

func TestFabricaGuard_OverlappingAndSymlinkedWorkspaceMounts(t *testing.T) {
	clock := fgTestClock()
	eng := NewFabricaGuardEngine()
	eng.now = clock.Now

	// 1. Offline lexical overlap + mount_observations (symlink, resolved alias, inode alias, kind mismatch).
	respObs := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{
			Grants: json.RawMessage(`{"workspace":[{"kind":"directory","path":"/workspace/results","access":"read_write"},{"kind":"file","path":"/workspace/results/out.txt","access":"read"}]}`),
			MountObservations: []FabricaMountObservation{
				{MachineID: "m1", ReservationID: "r1", Path: "/workspace/link", Kind: "directory", Access: "read", ResolvedPath: "/etc", IsSymlink: true, SymlinkTarget: "/etc"},
				{MachineID: "m1", ReservationID: "r1", Path: "/workspace/a", Kind: "file", Access: "read_write", DeviceID: 42, Inode: 9001, ActualKind: "file"},
				{MachineID: "m1", ReservationID: "r1", Path: "/workspace/b", Kind: "file", Access: "read", DeviceID: 42, Inode: 9001, ActualKind: "file"},
				{MachineID: "m1", ReservationID: "r2", Path: "/workspace/notrepo", Kind: "repo", Access: "read", ActualKind: "directory"},
			},
		}),
	})
	outObs := respObs.Data.(FabricaGuardResult)
	codesObs := fgFindingCodes(outObs)
	check(t, respObs.Action == "block", "expected block on symlink/overlap mounts")
	for _, want := range []string{"overlapping_workspace_mount", "symlinked_workspace_mount", "workspace_mount_kind_mismatch"} {
		_, ok := codesObs[want]
		check(t, ok, "missing mount finding %q; got %v", want, fabricaGuardSortedKeys(codesObs))
	}

	// 2. Local hardened os.OpenRoot + O_NOFOLLOW + os.SameFile workspace mount inspection: clean fixture.
	wsRoot := t.TempDir()
	check(t, os.MkdirAll(filepath.Join(wsRoot, "project", ".git"), 0o700) == nil, "mkdir project/.git")
	check(t, os.MkdirAll(filepath.Join(wsRoot, "results", "build"), 0o700) == nil, "mkdir results/build")
	check(t, os.WriteFile(filepath.Join(wsRoot, "input.json"), []byte(`{"ok":true}`), 0o600) == nil, "write input.json")

	inv, req := fgStrictInventoryAndRequest(wsRoot)
	sched, err := fabrica.NewScheduler(inv, fabrica.WithClock(clock))
	check(t, err == nil, "NewScheduler")
	_, err = sched.Reserve(req)
	check(t, err == nil, "Reserve")

	cleanResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: wsRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{
			State:                  mustJSON(t, sched.ExportState()),
			InspectWorkspaceMounts: true,
			RequireMountsUnderRoot: true,
		}),
	})
	cleanOut := cleanResp.Data.(FabricaGuardResult)
	check(t, cleanResp.Action == "ok" && cleanOut.Clean && cleanOut.Summary.MountsAudited >= 4, "expected clean local mount audit: %+v", cleanOut)

	// 3. Local inspection negative fixtures: leaf symlink, intermediate symlink, symlinked .git, hardlink alias, and outside-root mount.
	badRoot := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	check(t, os.WriteFile(outsideFile, []byte("secret"), 0o600) == nil, "write outside")
	check(t, os.WriteFile(filepath.Join(badRoot, "real.txt"), []byte("data"), 0o600) == nil, "write real.txt")
	check(t, os.Link(filepath.Join(badRoot, "real.txt"), filepath.Join(badRoot, "hardlink.txt")) == nil, "hardlink")
	check(t, os.Symlink(outsideFile, filepath.Join(badRoot, "leaf-link.txt")) == nil, "leaf symlink")
	check(t, os.MkdirAll(filepath.Join(badRoot, "targetdir"), 0o700) == nil, "mkdir targetdir")
	check(t, os.WriteFile(filepath.Join(badRoot, "targetdir", "child.txt"), []byte("x"), 0o600) == nil, "write child")
	check(t, os.Symlink(filepath.Join(badRoot, "targetdir"), filepath.Join(badRoot, "symparent")) == nil, "symparent")
	check(t, os.MkdirAll(filepath.Join(badRoot, "badrepo"), 0o700) == nil, "mkdir badrepo")
	check(t, os.Symlink(filepath.Join(badRoot, "targetdir"), filepath.Join(badRoot, "badrepo", ".git")) == nil, "symlink .git")

	badGrants := fabrica.Grants{
		Workspace: []fabrica.WorkspaceScope{
			{Kind: "file", Path: filepath.ToSlash(filepath.Join(badRoot, "real.txt")), Access: "read"},
			{Kind: "file", Path: filepath.ToSlash(filepath.Join(badRoot, "hardlink.txt")), Access: "read_write"},
			{Kind: "file", Path: filepath.ToSlash(filepath.Join(badRoot, "leaf-link.txt")), Access: "read"},
			{Kind: "file", Path: filepath.ToSlash(filepath.Join(badRoot, "symparent", "child.txt")), Access: "read"},
			{Kind: "repo", Path: filepath.ToSlash(filepath.Join(badRoot, "badrepo")), Access: "read"},
			{Kind: "file", Path: "/etc/hosts", Access: "read"},
		},
	}
	badResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: badRoot}, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{
			Grants:                 mustJSON(t, badGrants),
			InspectWorkspaceMounts: true,
			RequireMountsUnderRoot: true,
		}),
	})
	badOut := badResp.Data.(FabricaGuardResult)
	badCodes := fgFindingCodes(badOut)
	check(t, badResp.Action == "block", "expected block on local symlink/hardlink/outside mounts")
	for _, want := range []string{"symlinked_workspace_mount", "overlapping_workspace_mount", "workspace_mount_outside_root"} {
		_, ok := badCodes[want]
		check(t, ok, "missing local mount finding %q; got %v", want, fabricaGuardSortedKeys(badCodes))
	}
	// Verify all three symlink vectors were individually caught (leaf-link, symparent/child, badrepo/.git).
	symCount := 0
	for _, f := range badOut.Findings {
		if f.Code == "symlinked_workspace_mount" {
			symCount++
		}
	}
	check(t, symCount == 3, "expected 3 symlinked_workspace_mount findings (leaf, intermediate, .git), got %d: %+v", symCount, badOut.Findings)

	// 4. Cross-reservation write-mount overlap on same machine + state fence drift + expired active reservation leak.
	inv2, reqA := fgStrictInventoryAndRequest("")
	sched2, err := fabrica.NewScheduler(inv2, fabrica.WithClock(clock))
	check(t, err == nil, "NewScheduler 2")
	resA, err := sched2.Reserve(reqA)
	check(t, err == nil, "Reserve A")
	reqB := reqA.Clone()
	reqB.RequestID = "bounded-build-2"
	reqB.Grants.Workspace = []fabrica.WorkspaceScope{{Kind: "directory", Path: "/workspace/results/build/nested", Access: "read"}}
	_, err = sched2.Reserve(reqB)
	check(t, err == nil, "Reserve B")
	check(t, sched2.ReserveModelCall(resA.ID, resA.FenceToken, "unsettled-exp", "provider/model-v1", fabrica.ModelUsage{Tokens: 500, SpendMicros: 500}) == nil, "reserve unsettled-exp")
	st2 := sched2.ExportState()
	st2.Reservations[1].FenceToken = st2.NextSeq + 5 // fence drift above NextSeq
	engLater := NewFabricaGuardEngine()
	engLater.now = func() time.Time { return clock.Now().Add(10 * time.Minute) } // past 300s expiry
	rCross := mustTurn(t, engLater, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{State: mustJSON(t, st2)}),
	})
	crossCodes := fgFindingCodes(rCross.Data.(FabricaGuardResult))
	for _, want := range []string{"overlapping_workspace_mount", "fence_token_drift", "expired_active_reservation", "unsettled_upper_bound_leak"} {
		_, ok := crossCodes[want]
		check(t, ok, "missing cross-res/expiry finding %q; got %v", want, fabricaGuardSortedKeys(crossCodes))
	}
}

func TestFabricaGuard_HazardRecommendationsAndOptionalMCPNotify(t *testing.T) {
	clock := fgTestClock()
	inv, req := fgStrictInventoryAndRequest("")
	sched, err := fabrica.NewScheduler(inv, fabrica.WithClock(clock))
	check(t, err == nil, "NewScheduler")
	res, err := sched.Reserve(req)
	check(t, err == nil, "Reserve")
	check(t, sched.ReserveModelCall(res.ID, res.FenceToken, "leak-1", "provider/model-v1", fabrica.ModelUsage{Tokens: 18000, SpendMicros: 220000}) == nil, "ReserveModelCall")

	eng := NewFabricaGuardEngine()
	eng.now = clock.Now
	cli := &mockSidecarClient{}
	auth := exthelper.ExecAuthEnvelope{SwarmID: "swm-notify"}

	// 1. notify=false: recommendations generated, zero MCP calls made.
	rNoNotify := mustTurn(t, eng, cli, auth, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{State: mustJSON(t, sched.ExportState()), Notify: false}),
	})
	dNoNotify := rNoNotify.Data.(FabricaGuardResult)
	check(t, rNoNotify.Action == "hazard" && rNoNotify.MCPCalls == 0 && len(cli.mcpCalls) == 0 && len(dNoNotify.Recommendations) == 3,
		"expected 3 recommendations and 0 MCP calls: %+v", dNoNotify)
	for _, rec := range dNoNotify.Recommendations {
		if rec.Tool == "nex_steer" {
			check(t, rec.Arguments["layer"] == fabricaGuardDefaultSteerLayer, "nex_steer must use safe L3 layer, got %v", rec.Arguments["layer"])
		}
	}

	// 2. notify=true, apply_steer=false: posts blackboard + #hazards board, does not call nex_steer.
	rNotify := mustTurn(t, eng, cli, auth, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{State: mustJSON(t, sched.ExportState()), Notify: true}),
	})
	dNotify := rNotify.Data.(FabricaGuardResult)
	check(t, rNotify.MCPCalls == 2 && dNotify.BlackboardPosted && dNotify.HazardBoardPosted && !dNotify.SteerPosted,
		"expected blackboard+board only: resp=%+v data=%+v", rNotify, dNotify)
	check(t, len(cli.mcpCalls) == 2 && cli.mcpCalls[0].Tool == "nex_blackboard_put" && cli.mcpCalls[1].Tool == "nex_board_post" && cli.mcpCalls[1].Args["channel"] == "hazards",
		"unexpected MCP calls: %+v", cli.mcpCalls)

	// 3. notify=true, apply_steer=true: also applies L3 nex_steer.
	cli2 := &mockSidecarClient{}
	rSteer := mustTurn(t, eng, cli2, auth, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{State: mustJSON(t, sched.ExportState()), Notify: true, ApplySteer: true}),
	})
	dSteer := rSteer.Data.(FabricaGuardResult)
	check(t, rSteer.MCPCalls == 3 && dSteer.BlackboardPosted && dSteer.HazardBoardPosted && dSteer.SteerPosted,
		"expected all 3 MCP calls: resp=%+v data=%+v", rSteer, dSteer)
	check(t, cli2.mcpCalls[2].Tool == "nex_steer" && cli2.mcpCalls[2].Args["layer"] == 3, "unexpected steer call: %+v", cli2.mcpCalls[2])
}

func TestFabricaGuard_SecurityHardeningSnapshotDriftAndConcurrency(t *testing.T) {
	eng := NewFabricaGuardEngine()
	wsDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.json")
	check(t, os.WriteFile(outside, []byte(`{}`), 0o600) == nil, "write outside")
	check(t, os.Symlink(outside, filepath.Join(wsDir, "link.json")) == nil, "symlink outside")
	check(t, os.MkdirAll(filepath.Join(wsDir, "subdir"), 0o700) == nil, "mkdir subdir")
	check(t, os.WriteFile(filepath.Join(wsDir, "subdir", "ok.json"), []byte(`{}`), 0o600) == nil, "write ok")
	check(t, os.Symlink(filepath.Join(wsDir, "subdir"), filepath.Join(wsDir, "symdir")) == nil, "symlink dir")
	oversized := filepath.Join(wsDir, "huge.json")
	check(t, os.WriteFile(oversized, bytes.Repeat([]byte(" "), fabricaGuardMaxStateBytes+16), 0o600) == nil, "write huge")

	auth := exthelper.ExecAuthEnvelope{SwarmID: "swm-sec", WorkspaceRoot: wsDir}
	badPayloads := []struct {
		name    string
		payload json.RawMessage
	}{
		{"unknown_outer_field", json.RawMessage(`{"bogus_field":true}`)},
		{"uppercase_outer_key", json.RawMessage(`{"Notify":true}`)},
		{"duplicate_outer_key", json.RawMessage(`{"notify":false,"notify":true}`)},
		{"trailing_json", json.RawMessage(`{}{}`)},
		{"non_object_payload", json.RawMessage(`[]`)},
		{"null_payload", json.RawMessage(`null`)},
		{"invalid_now_utc", json.RawMessage(`{"now_utc":"not-a-timestamp"}`)},
		{"invalid_base64", json.RawMessage(`{"state_base64":"!!!bad!!!"}`)},
		{"conflicting_state_sources", json.RawMessage(`{"state":{},"state_path":"subdir/ok.json"}`)},
		{"path_traversal", json.RawMessage(`{"state_path":"../outside.json"}`)},
		{"absolute_outside_path", mustJSON(t, FabricaGuardInput{StatePath: outside})},
		{"leaf_symlink_state_path", json.RawMessage(`{"state_path":"link.json"}`)},
		{"dir_symlink_state_path", json.RawMessage(`{"state_path":"symdir/ok.json"}`)},
		{"directory_state_path", json.RawMessage(`{"state_path":"subdir"}`)},
		{"oversized_state_path", json.RawMessage(`{"state_path":"huge.json"}`)},
		{"bad_call_timestamp", json.RawMessage(`{"call_events":[{"reservation_id":"r1","fence_token":1,"call_id":"c1","started_at_utc":"bad-ts"}]}`)},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := eng.HandleTurn(context.Background(), nil, auth, exthelper.TurnRequest{Payload: tc.payload})
			check(t, err != nil && resp.Action == "error", "%s expected fail-closed error, got resp=%+v err=%v", tc.name, resp, err)
		})
	}

	// Snapshot inconsistencies, state/snapshot drift, credit drift, and bounded max_findings cap.
	clock := fgTestClock()
	inv, req := fgStrictInventoryAndRequest("")
	sched, err := fabrica.NewScheduler(inv, fabrica.WithClock(clock))
	check(t, err == nil, "NewScheduler")
	_, err = sched.Reserve(req)
	check(t, err == nil, "Reserve")
	st := sched.ExportState()
	st.TotalSpent += 500 // accounting drift
	snap := sched.Snapshot()
	snap.UsedCPUMilli += 100 // capacity inconsistency
	snap.ActiveReservations = 99
	snap.Machines[0].Cordoned = true
	snap.Owners[0].Remaining = 999999

	eng.now = clock.Now
	rDrift := mustTurn(t, eng, nil, auth, exthelper.TurnRequest{
		Payload: mustJSON(t, FabricaGuardInput{
			State:    mustJSON(t, st),
			Snapshot: mustJSON(t, snap),
			Policy:   FabricaGuardPolicy{MaxFindings: 3},
		}),
	})
	dDrift := rDrift.Data.(FabricaGuardResult)
	check(t, len(dDrift.Findings) == 3 && dDrift.Summary.TruncatedFindings == dDrift.Summary.FindingsTotal-3 && dDrift.Summary.FindingsTotal >= 5,
		"expected bounded findings cap=3: %+v", dDrift.Summary)
	check(t, dDrift.Findings[0].Severity == "critical", "expected critical findings sorted first: %+v", dDrift.Findings)

	// Concurrency safety under -race on shared engine instance.
	cleanState := mustJSON(t, sched.ExportState())
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			resp, err := eng.HandleTurn(context.Background(), nil, auth, exthelper.TurnRequest{
				Payload: mustJSON(t, FabricaGuardInput{State: cleanState}),
			})
			if err != nil || resp.Action != "ok" {
				t.Errorf("concurrent HandleTurn failed: resp=%+v err=%v", resp, err)
			}
		})
	}
	wg.Wait()
}

func fgHas(res FabricaGuardResult, code, callID string) bool {
	return slices.ContainsFunc(res.Findings, func(f FabricaGuardFinding) bool {
		return f.Code == code && (callID == "" || f.CallID == callID)
	})
}

// Rejected (stale-fence / zero-fence / wrong-model) events must never mutate the
// simulated overlay, mirroring fabrica/model_gate.go refusal-before-effect semantics.
func TestFabricaGuard_RejectedCallEventsDoNotMutateOverlay(t *testing.T) {
	clock := fgTestClock()
	inv, req := fgStrictInventoryAndRequest("")
	sched, err := fabrica.NewScheduler(inv, fabrica.WithClock(clock))
	check(t, err == nil, "NewScheduler: %v", err)
	res, err := sched.Reserve(req)
	check(t, err == nil, "Reserve: %v", err)
	state := mustJSON(t, sched.ExportState())
	eng := NewFabricaGuardEngine()
	eng.now = clock.Now
	run := func(events []FabricaCallEvent) FabricaGuardResult {
		t.Helper()
		return mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, FabricaGuardInput{State: state, CallEvents: events}),
		}).Data.(FabricaGuardResult)
	}
	m, f := "provider/model-v1", res.FenceToken
	old := clock.Now().Add(-time.Hour).Format(time.RFC3339)

	// (a) Stale-fence and zero-fence reserves are refused before effect; the
	// fence-refreshed retry with the same call_id and a fresh call_id stay clean.
	a := run([]FabricaCallEvent{
		{ReservationID: res.ID, FenceToken: f + 1, CallID: "c1", Model: m, Upper: fabrica.ModelUsage{Tokens: 15000, SpendMicros: 150000}, StartedAtUTC: old},
		{ReservationID: res.ID, FenceToken: 0, CallID: "c0", Model: m, Upper: fabrica.ModelUsage{Tokens: 15000, SpendMicros: 150000}, StartedAtUTC: old},
		{ReservationID: res.ID, FenceToken: f, CallID: "c1", Model: m, Upper: fabrica.ModelUsage{Tokens: 15000, SpendMicros: 150000}},
		{ReservationID: res.ID, FenceToken: f, CallID: "c2", Model: m, Upper: fabrica.ModelUsage{Tokens: 5000, SpendMicros: 50000}},
		{Operation: "settle", ReservationID: res.ID, FenceToken: f, CallID: "c1", Actual: fabrica.ModelUsage{Tokens: 9000, SpendMicros: 90000}},
		{Operation: "settle", ReservationID: res.ID, FenceToken: f, CallID: "c2", Actual: fabrica.ModelUsage{Tokens: 4000, SpendMicros: 40000}},
	})
	check(t, fgHas(a, "fence_token_drift", "c1") && fgHas(a, "fence_token_drift", "c0"), "expected fence findings: %+v", a.Findings)
	for _, bad := range []string{"duplicate_call_id_retry", "model_budget_exceeded", "unsettled_upper_bound_leak", "conflicting_settlement_retry", "settlement_for_unknown_call"} {
		check(t, !fgHas(a, bad, ""), "rejected reserve polluted overlay (%s): %+v", bad, a.Findings)
	}
	check(t, len(a.Findings) == 2, "expected only the two fence findings, got %+v", a.Findings)

	// (b) Stale-fence, zero-fence and wrong-model settlements leave the hold intact:
	// an over-cap reserve is still caught and the valid settlement applies cleanly.
	b := run([]FabricaCallEvent{
		{ReservationID: res.ID, FenceToken: f, CallID: "h1", Model: m, Upper: fabrica.ModelUsage{Tokens: 18000, SpendMicros: 200000}},
		{Operation: "settle", ReservationID: res.ID, FenceToken: f + 7, CallID: "h1", Actual: fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}},
		{Operation: "settle", ReservationID: res.ID, FenceToken: 0, CallID: "h1", Actual: fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}},
		{Operation: "settle", ReservationID: res.ID, FenceToken: f, CallID: "h1", Model: "local/model-v2", Actual: fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}},
		{ReservationID: res.ID, FenceToken: f, CallID: "h2", Model: m, Upper: fabrica.ModelUsage{Tokens: 5000, SpendMicros: 50000}},
		{Operation: "settle", ReservationID: res.ID, FenceToken: f, CallID: "h1", Actual: fabrica.ModelUsage{Tokens: 1000, SpendMicros: 10000}},
		{ReservationID: res.ID, FenceToken: f, CallID: "h3", Model: m, Upper: fabrica.ModelUsage{Tokens: 1000, SpendMicros: 10000}},
	})
	check(t, fgHas(b, "model_budget_exceeded", "h2"), "hold released by refused settlement (budget bypass): %+v", b.Findings)
	check(t, fgHas(b, "substituted_model_id", "h1") && fgHas(b, "fence_token_drift", "h1"), "expected refusal findings: %+v", b.Findings)
	check(t, !fgHas(b, "conflicting_settlement_retry", "") && !fgHas(b, "model_budget_exceeded", "h3"),
		"valid settlement after refusals must apply cleanly and free headroom: %+v", b.Findings)

	// Ground truth: the real Fabrica scheduler agrees (refusals leave the hold; h2 over cap).
	check(t, sched.ReserveModelCall(res.ID, f+1, "c1", m, fabrica.ModelUsage{Tokens: 1, SpendMicros: 1}) != nil, "fabrica must refuse stale fence")
	check(t, sched.ReserveModelCall(res.ID, f, "h1", m, fabrica.ModelUsage{Tokens: 18000, SpendMicros: 200000}) == nil, "reserve h1")
	check(t, sched.SettleModelCall(res.ID, f+7, "h1", fabrica.ModelUsage{Tokens: 100, SpendMicros: 100}) != nil, "fabrica must refuse stale settle")
	check(t, sched.ReserveModelCall(res.ID, f, "h2", m, fabrica.ModelUsage{Tokens: 5000, SpendMicros: 50000}) != nil, "fabrica must refuse over-cap h2")
	check(t, sched.SettleModelCall(res.ID, f, "h1", fabrica.ModelUsage{Tokens: 1000, SpendMicros: 10000}) == nil, "valid settle")
	check(t, sched.ReserveModelCall(res.ID, f, "h3", m, fabrica.ModelUsage{Tokens: 1000, SpendMicros: 10000}) == nil, "h3 fits after settle")
}

func TestFabricaGuard_OwnerDriftRootMountAndSnapshotOverflow(t *testing.T) {
	clock := fgTestClock()
	eng := NewFabricaGuardEngine()
	eng.now = clock.Now

	// Uncapped owner (absent from owner_budgets) omitted from exported owner_spent.
	inv, req := fgStrictInventoryAndRequest("")
	sched, err := fabrica.NewScheduler(inv, fabrica.WithClock(clock))
	check(t, err == nil, "NewScheduler")
	free := req.Clone()
	free.RequestID, free.Owner, free.Grants = "free-1", "free-owner", nil
	fr, err := sched.Reserve(free)
	check(t, err == nil && fr.FinalCost > 0, "Reserve uncapped owner: %+v %v", fr, err)
	st := sched.ExportState()
	_, hadOwner := st.OwnerSpent["free-owner"]
	check(t, hadOwner, "precondition: exported owner_spent includes free-owner")
	delete(st.OwnerSpent, "free-owner")
	out := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, FabricaGuardInput{State: mustJSON(t, st)})}).Data.(FabricaGuardResult)
	check(t, slices.ContainsFunc(out.Findings, func(f FabricaGuardFinding) bool {
		return f.Code == "credit_accounting_drift" && strings.Contains(f.Detail, `owner_spent["free-owner"]`)
	}), "missing owner drift for omitted uncapped owner: %+v", out.Findings)

	// Mounting mount_root itself as a repo must be inside root (and its .git inspected).
	inspect := func(root string) FabricaGuardResult {
		t.Helper()
		g := mustJSON(t, fabrica.Grants{Workspace: []fabrica.WorkspaceScope{{Kind: "repo", Path: filepath.ToSlash(root), Access: "read"}}})
		return mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{WorkspaceRoot: root}, exthelper.TurnRequest{
			Payload: mustJSON(t, FabricaGuardInput{Grants: g, InspectWorkspaceMounts: true, RequireMountsUnderRoot: true}),
		}).Data.(FabricaGuardResult)
	}
	good := t.TempDir()
	check(t, os.Mkdir(filepath.Join(good, ".git"), 0o700) == nil, "mkdir .git")
	g := inspect(good)
	check(t, g.Status == "ok" && g.Summary.MountsAudited == 1, "root repo mount should be clean: %+v", g)

	noGit := inspect(t.TempDir())
	check(t, fgHas(noGit, "workspace_mount_kind_mismatch", "") && !fgHas(noGit, "workspace_mount_outside_root", ""), "root without .git: %+v", noGit.Findings)

	symGit := t.TempDir()
	check(t, os.Symlink(t.TempDir(), filepath.Join(symGit, ".git")) == nil, "symlink .git")
	sg := inspect(symGit)
	check(t, fgHas(sg, "symlinked_workspace_mount", "") && !fgHas(sg, "workspace_mount_outside_root", ""), "root with symlinked .git: %+v", sg.Findings)

	// Files still may never resolve to the root directory itself.
	_, rerr := fabricaGuardReadScopedFile(good, good, 1024)
	check(t, rerr != nil, "state_path equal to workspace root must fail closed")

	// Crafted MaxInt64 snapshot counters must not wrap.
	snap := sched.Snapshot()
	snap.UsedCPUMilli, snap.FreeCPUMilli, snap.TotalCPUMilli = math.MaxInt64, 1, math.MaxInt64
	so := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, FabricaGuardInput{Snapshot: mustJSON(t, snap)})}).Data.(FabricaGuardResult)
	check(t, fgHas(so, "snapshot_capacity_inconsistency", ""), "overflowing snapshot counters must be flagged: %+v", so.Findings)
	check(t, fabricaGuardCountersReconcile(3, 4, 7) && !fabricaGuardCountersReconcile(math.MaxInt64, 1, math.MinInt64), "counter reconcile helper")
}
