package verifier

import (
	"context"
	"encoding/json"
	"maps"
	"sync"
	"testing"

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
