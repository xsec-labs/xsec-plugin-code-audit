// Package hostctx resolves which xSec project a tool call belongs to.
//
// The host signs a short-lived context handle for every tools/call of a trusted plugin and passes it in the
// request's _meta. The sidecar trades the handle for the call's identity through Desktop's Host SDK v2
// /plugin-host-rpc route (method host.context.resolve). Without a host endpoint (tests, standalone use) every
// call belongs to the project "local".
package hostctx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xsec-labs/xsec-plugins/sdk/go/hostsdk"
)

const (
	// DefaultProject is used when a valid host context does not bind a specific project.
	DefaultProject = "default"
	// StandaloneProject is used when there is no host at all.
	StandaloneProject = "local"

	defaultRole       = "parent"
	defaultRPCTimeout = 15 * time.Second
)

// Identity is who is calling.
type Identity struct {
	ProjectID string
	// Role is "parent" or "sub"; empty is treated as parent (standalone).
	Role string
	// AssignmentID is the host task assignment of the caller, when the host reports it. Background audit passes
	// are bound to it: only the same assignment may keep writing to a pass.
	AssignmentID string
}

// Resolver turns a context handle into an Identity.
type Resolver interface {
	Resolve(ctx context.Context, handle, tool string) (Identity, error)
}

// Standalone resolves every call to the local project.
type Standalone struct{}

// Resolve implements Resolver.
func (Standalone) Resolve(context.Context, string, string) (Identity, error) {
	return Identity{ProjectID: StandaloneProject, Role: defaultRole}, nil
}

// Host resolves caller identity through Desktop's Host SDK v2 client.
type Host struct {
	client *hostsdk.Client
}

// NewHost validates a loopback Host RPC endpoint and constructs a Host resolver.
func NewHost(endpoint string) (*Host, error) {
	client, err := hostsdk.New(endpoint, defaultRPCTimeout)
	if err != nil {
		return nil, err
	}
	return &Host{client: client}, nil
}

// Resolve implements Resolver via Host SDK v2 host.context.resolve.
func (h *Host) Resolve(ctx context.Context, handle, tool string) (Identity, error) {
	if strings.TrimSpace(handle) == "" {
		return Identity{}, errors.New("the host did not send a context handle")
	}
	res, err := h.client.ResolveContext(ctx, handle, tool)
	if err != nil {
		return Identity{}, fmt.Errorf("host RPC: %w", err)
	}
	project := strings.TrimSpace(res.ProjectID)
	if project == "" {
		project = DefaultProject
	}
	role := strings.TrimSpace(res.Role)
	if role == "" {
		role = defaultRole
	}
	return Identity{
		ProjectID:    project,
		Role:         role,
		AssignmentID: res.AssignmentID,
	}, nil
}
