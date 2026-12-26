package helpers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/nectere/sdk/exthelper"
)

func check(t *testing.T, cond bool, format string, args ...any) {
	t.Helper()
	if !cond {
		t.Fatalf(format, args...)
	}
}

func must[T any](t *testing.T) func(T, error) T {
	t.Helper()
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	return must[[]byte](t)(json.Marshal(v))
}

func mustTurn(t *testing.T, eng exthelper.Engine, cli exthelper.SidecarClient, auth exthelper.ExecAuthEnvelope, req exthelper.TurnRequest) exthelper.TurnResponse {
	t.Helper()
	return must[exthelper.TurnResponse](t)(eng.HandleTurn(context.Background(), cli, auth, req))
}

type mockMCPCall struct {
	Tool string
	Args map[string]any
}

type mockSidecarClient struct {
	mu         sync.Mutex
	mcpCalls   []mockMCPCall
	mcpHandler func(tool string, args map[string]any) (*exthelper.MCPCallResult, error)
}

func (m *mockSidecarClient) CallMCP(_ context.Context, toolName string, args map[string]any) (*exthelper.MCPCallResult, error) {
	m.mu.Lock()
	cp := maps.Clone(args)
	m.mcpCalls = append(m.mcpCalls, mockMCPCall{toolName, cp})
	h := m.mcpHandler
	m.mu.Unlock()
	if h != nil {
		return h(toolName, cp)
	}
	return &exthelper.MCPCallResult{Content: []exthelper.MCPContentBlock{{Type: "text", Text: "ok"}}}, nil
}

func (m *mockSidecarClient) GetJSON(context.Context, string, any) error       { return nil }
func (m *mockSidecarClient) PostJSON(context.Context, string, any, any) error { return nil }
func (m *mockSidecarClient) UpdateToken(string)                               {}

func TestGateWitnessEngine_ChecksReviewsAndPathContainment(t *testing.T) {
	wsDir, content := t.TempDir(), `{"status":"ok","tests":12}`
	check(t, os.WriteFile(filepath.Join(wsDir, "deliverable.json"), []byte(content), 0o600) == nil, "WriteFile")
	sum := sha256.Sum256([]byte(content))
	wantSHA := hex.EncodeToString(sum[:])

	eng := NewGateWitnessEngine()
	eng.CommandRunner = func(_ context.Context, argv []string, _ string, _ time.Duration) (int, string, error) {
		if len(argv) > 0 && argv[0] == "failcmd" {
			return 1, "FAIL: race detected", nil
		}
		return 0, "PASS: all 12 tests ok", nil
	}
	mockCli := &mockSidecarClient{
		mcpHandler: func(tool string, _ map[string]any) (*exthelper.MCPCallResult, error) {
			if tool == "nex_artifact_read" {
				return &exthelper.MCPCallResult{Content: []exthelper.MCPContentBlock{{Type: "text", Text: content}}, StructuredContent: map[string]any{"content": content}}, nil
			}
			return &exthelper.MCPCallResult{Content: []exthelper.MCPContentBlock{{Type: "text", Text: "recorded"}}}, nil
		},
	}
	_, emptyErr := eng.HandleTurn(context.Background(), mockCli, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{SwarmID: "swm-gw", TaskName: "t1", Payload: json.RawMessage(`{"checks":[]}`)})
	check(t, emptyErr != nil, "expected fail-closed error on empty checks")

	outside := filepath.Join(t.TempDir(), "secret.txt")
	check(t, os.WriteFile(outside, []byte("secret"), 0o600) == nil && os.Symlink(outside, filepath.Join(wsDir, "escape-link.txt")) == nil, "outside/symlink setup")
	realEng, submitFalse := NewGateWitnessEngine(), false

	for _, tc := range []struct {
		runner    exthelper.Engine
		cli       exthelper.SidecarClient
		task, act string
		checks    []GateCheckSpec
		pass      bool
		failed    int
		park      bool
		submitRev *bool
		wantExit0 int
		detailSub string
	}{
		{eng, mockCli, "t1", "approve", []GateCheckSpec{
			{Name: "unit_tests", Kind: "command", Argv: []string{"go", "test"}, MustContain: []string{"PASS"}},
			{Name: "file_sha", Kind: "file_exists", Path: "deliverable.json", ExpectedSHA256: wantSHA},
			{Name: "artifact_json", Kind: "json_valid", RequiredKeys: []string{"status", "tests"}, MaxLines: 5},
		}, true, 0, true, nil, 0, ""},
		{eng, mockCli, "t2", "dissent", []GateCheckSpec{
			{Name: "failing_tests", Kind: "command", Argv: []string{"failcmd"}},
			{Name: "escape_attempt", Kind: "file_exists", Path: "../../etc/passwd"},
		}, false, 2, false, nil, 0, "escapes workspace root"},
		{realEng, nil, "t-exit3", "approve", []GateCheckSpec{{Name: "expect_exit_3", Kind: "command", Argv: []string{"sh", "-c", "echo expected-nonzero; exit 3"}, ExpectedExit: 3, MustContain: []string{"expected-nonzero"}}}, true, 0, false, &submitFalse, 3, ""},
		{realEng, nil, "t-fail", "dissent", []GateCheckSpec{{Name: "expect_exit_0", Kind: "command", Argv: []string{"sh", "-c", "exit 3"}, ExpectedExit: 0}, {Name: "symlink_escape", Kind: "file_exists", Path: "escape-link.txt"}}, false, 2, false, &submitFalse, 3, "escapes workspace root"},
	} {
		resp := mustTurn(t, tc.runner, tc.cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-gw", WorkspaceRoot: wsDir}, exthelper.TurnRequest{
			TaskName: tc.task, Park: tc.park,
			Payload: mustJSON(t, GateWitnessPayload{SwarmID: "swm-gw", TaskName: tc.task, SubmitReview: tc.submitRev, Checks: tc.checks}),
		})
		res := resp.Data.(GateWitnessResult)
		check(t, resp.Action == tc.act && res.Passed == tc.pass && res.Dissent != tc.pass && res.ChecksFailed == tc.failed, "%s: resp=%+v res=%+v", tc.task, resp, res)
		if tc.cli != nil {
			last := mockCli.mcpCalls[len(mockCli.mcpCalls)-1]
			check(t, res.ReviewSubmitted && last.Tool == "nex_witness_review" && last.Args["dissent"] == !tc.pass && (!tc.park || last.Args["park"] == true), "%s review: res=%+v call=%+v", tc.task, res, last)
		}
		check(t, tc.wantExit0 == 0 || res.Results[0].ExitCode == tc.wantExit0, "%s exit=%d want %d", tc.task, res.Results[0].ExitCode, tc.wantExit0)
		check(t, tc.detailSub == "" || strings.Contains(res.Results[len(res.Results)-1].Detail, tc.detailSub), "%s detail: %+v", tc.task, res.Results)
	}
}

func TestPacerEngine_AIMDCycleAndQuotaGuards(t *testing.T) {
	eng, cli, auth := NewPacerEngine(), &mockSidecarClient{}, exthelper.ExecAuthEnvelope{SwarmID: "swm-pace"}
	for idx, tc := range []struct {
		in                                      PacerInput
		wantAction                              string
		wantPrev, wantRec, wantBatch            int
		wantBackoff, wantAdv, wantRes, wantStop bool
	}{
		{PacerInput{NowUTC: "2026-12-09T04:00:00Z", ReadyTasks: 10, ActiveWorkers: 2, QuotaBuckets: []QuotaBucketSample{{BucketID: "google-pro", RemainingPct: 80}}}, "increase", 4, 5, 3, false, false, false, false},
		{PacerInput{NowUTC: "2026-12-09T04:00:10Z", ReadyTasks: 10, ActiveWorkers: 4, RateLimit429Count: 2, EmitAdvisory: true}, "decrease", 5, 2, 0, true, true, false, false},
		{PacerInput{NowUTC: "2026-12-09T04:00:20Z", ReadyTasks: 10, ActiveWorkers: 1}, "hold", 2, 2, 1, false, false, false, false},
		{PacerInput{NowUTC: "2026-12-09T04:01:00Z", ReadyTasks: 10, ActiveWorkers: 1, QuotaBuckets: []QuotaBucketSample{{BucketID: "opus-wtu", Unit: "WTU", RemainingPct: 30}}}, "hold", 2, 2, 1, false, false, true, false},
		{PacerInput{NowUTC: "2026-12-09T04:01:10Z", ReadyTasks: 10, ActiveWorkers: 1, QuotaBuckets: []QuotaBucketSample{{BucketID: "opus-wtu", Unit: "WTU", RemainingPct: 3}}}, "pause", 2, 1, 0, true, false, true, true},
	} {
		d := mustTurn(t, eng, cli, auth, exthelper.TurnRequest{SwarmID: "swm-pace", Payload: mustJSON(t, tc.in)}).Data.(PacerDecision)
		check(t, d.Action == tc.wantAction && d.PreviousConcurrency == tc.wantPrev && d.RecommendedConcurrency == tc.wantRec && d.RecommendedDispatchBatch == tc.wantBatch && (d.BackoffMs > 0) == tc.wantBackoff && d.AdvisoryPosted == tc.wantAdv && d.ProtectVerifierReserve == tc.wantRes && d.PauseNonCritical == tc.wantStop, "tick[%d]: %+v", idx, d)
	}
}

func TestManagedReportBinding(t *testing.T) {
	const content = "settled report"
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])
	for _, test := range []struct {
		name      string
		truncated bool
		digest    string
		dissent   bool
	}{
		{"complete", false, digest, false},
		{"truncated", true, digest, true},
		{"missing digest", false, "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cli := &mockSidecarClient{mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
				switch tool {
				case "nex_artifact_read":
					return &exthelper.MCPCallResult{StructuredContent: map[string]any{"content": content, "digest": test.digest, "truncated": test.truncated}}, nil
				case "nex_witness_review":
					if args["expected_report_hash"] != "report-hash" || args["dissent"] != test.dissent || args["task_name"] != "check" {
						t.Fatalf("unexpected review: %+v", args)
					}
					return &exthelper.MCPCallResult{}, nil
				default:
					t.Fatalf("unexpected tool %q", tool)
					return nil, nil
				}
			}}
			resp := mustTurn(t, NewGateWitnessEngine(), cli, exthelper.ExecAuthEnvelope{SwarmID: "example"}, exthelper.TurnRequest{
				TaskName: "check", Payload: mustJSON(t, GateWitnessPayload{ExpectedReportHash: "report-hash", Checks: []GateCheckSpec{{Kind: "artifact_check", ExpectedSHA256: digest}}}),
			})
			if resp.MCPCalls != 2 || !resp.Data.(GateWitnessResult).ReviewSubmitted {
				t.Fatalf("turn: %+v", resp)
			}
		})
	}
}
