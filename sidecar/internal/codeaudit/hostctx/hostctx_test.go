package hostctx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func serve(t *testing.T, handler http.HandlerFunc) *Host {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	h, err := NewHost(srv.URL+"/plugin-host-rpc", nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestResolve(t *testing.T) {
	var gotMethod, gotTool string
	h := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer handle-1" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Method string `json:"method"`
			Params struct {
				Tool string `json:"tool"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotMethod = req.Method
		gotTool = req.Params.Tool
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"pluginId":"com.xsec.code-audit","projectId":"p-7","role":"sub","assignmentId":"asg-9"}}`))
	})

	id, err := h.Resolve(context.Background(), "handle-1", "code_audit_run_get")
	if err != nil || id.ProjectID != "p-7" || id.Role != "sub" || id.AssignmentID != "asg-9" {
		t.Fatalf("unexpected resolve result: %+v %v", id, err)
	}
	if gotMethod != "host.context.resolve" || gotTool != "code_audit_run_get" {
		t.Fatalf("unexpected RPC request: method=%q tool=%q", gotMethod, gotTool)
	}
	if _, err := h.Resolve(context.Background(), "", "x"); err == nil {
		t.Fatal("a call without a handle must fail")
	}
	if _, err := h.Resolve(context.Background(), "wrong", "x"); err == nil {
		t.Fatal("a rejected handle must fail")
	}
}

func TestResolveEmptyProjectDefaults(t *testing.T) {
	h := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"pluginId":"com.xsec.code-audit"}}`))
	})
	id, err := h.Resolve(context.Background(), "handle-1", "t")
	if err != nil || id.ProjectID != DefaultProject || id.Role != defaultRole {
		t.Fatalf("unexpected default identity: %+v %v", id, err)
	}
}

func TestResolveRPCErrorFailsClosed(t *testing.T) {
	h := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not implemented: host.context.resolve"}}`))
	})
	if _, err := h.Resolve(context.Background(), "handle-1", "t"); err == nil {
		t.Fatal("RPC error must fail closed without fallback")
	}
}

func TestRemoteEndpointRefused(t *testing.T) {
	if _, err := NewHost("http://example.com/plugin-host-rpc", nil); err == nil {
		t.Fatal("a non-loopback endpoint must be refused")
	}
}

func TestEndpointFromEnvPrecedence(t *testing.T) {
	t.Setenv(RPCURLEnv, "http://127.0.0.1:43123/plugin-host-rpc")
	t.Setenv(EndpointEnv, "http://127.0.0.1:40000/plugin-host-rpc")
	if got := EndpointFromEnv(); got != "http://127.0.0.1:43123/plugin-host-rpc" {
		t.Fatalf("got %q, want primary XSEC_HOST_RPC_URL", got)
	}
	t.Setenv(RPCURLEnv, "")
	if got := EndpointFromEnv(); got != "http://127.0.0.1:40000/plugin-host-rpc" {
		t.Fatalf("got %q, want legacy XSEC_PLUGIN_HOST_RPC_ENDPOINT", got)
	}
}
