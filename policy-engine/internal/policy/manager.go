// Package policy provides policy lifecycle management for SIGIL.
package policy

import (
	"context"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/sigil-mesh/sigil/policy-engine/internal/opa"
)

// Manager coordinates policy operations between the OPA engine,
// NL-to-Rego compiler, and policy store.
type Manager struct {
	engine   *opa.Engine
	compiler *opa.Compiler
	store    *Store
	logger   *zap.SugaredLogger
}

// NewManager creates a new policy manager.
func NewManager(engine *opa.Engine, compiler *opa.Compiler, store *Store, logger *zap.SugaredLogger) *Manager {
	return &Manager{
		engine:   engine,
		compiler: compiler,
		store:    store,
		logger:   logger,
	}
}

// CreatePolicy creates a new policy from Rego source.
func (m *Manager) CreatePolicy(name, source, description string) error {
	// Load into OPA engine (validates compilation)
	if err := m.engine.LoadPolicy(name, source, description); err != nil {
		return fmt.Errorf("failed to load policy: %w", err)
	}

	// Store persistently
	record := PolicyRecord{
		Name:        name,
		Source:      source,
		Description: description,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
		Active:      true,
		Version:     1,
	}
	m.store.Save(record)

	m.logger.Infow("policy created", "name", name)
	return nil
}

// CreatePolicyFromNL creates a policy from a natural language description.
func (m *Manager) CreatePolicyFromNL(ctx context.Context, name, nlDescription string) (*opa.CompileResult, error) {
	// Compile NL to Rego
	result, err := m.compiler.Compile(ctx, opa.CompileRequest{
		Description: nlDescription,
		PackageName: "sigil.custom." + name,
	})
	if err != nil {
		return nil, fmt.Errorf("NL compilation failed: %w", err)
	}

	// Load the generated policy
	if err := m.engine.LoadPolicy(name, result.RegoSource, nlDescription); err != nil {
		return nil, fmt.Errorf("failed to load generated policy: %w", err)
	}

	// Store
	record := PolicyRecord{
		Name:          name,
		Source:        result.RegoSource,
		Description:   nlDescription,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		Active:        true,
		Version:       1,
		GeneratedFrom: nlDescription,
	}
	m.store.Save(record)

	m.logger.Infow("policy created from NL",
		"name", name,
		"confidence", result.Confidence,
		"from_template", result.FromTemplate,
	)

	return result, nil
}

// EvaluateAccess evaluates whether an agent can perform an action.
func (m *Manager) EvaluateAccess(ctx context.Context, input opa.EvalInput) (*opa.EvalResult, error) {
	return m.engine.Evaluate(ctx, input)
}

// ListPolicies returns all policies.
func (m *Manager) ListPolicies() []*opa.PolicyModule {
	return m.engine.ListPolicies()
}

// GetPolicy returns a specific policy.
func (m *Manager) GetPolicy(name string) (*opa.PolicyModule, error) {
	return m.engine.GetPolicy(name)
}

// DeletePolicy removes a policy.
func (m *Manager) DeletePolicy(name string) error {
	if err := m.engine.RemovePolicy(name); err != nil {
		return err
	}
	m.store.Delete(name)
	m.logger.Infow("policy deleted", "name", name)
	return nil
}

// TogglePolicy enables or disables a policy.
func (m *Manager) TogglePolicy(name string, active bool) error {
	return m.engine.SetPolicyActive(name, active)
}
