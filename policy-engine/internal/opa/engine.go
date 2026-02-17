// Package opa provides OPA (Open Policy Agent) Rego policy evaluation for SIGIL.
//
// The engine loads Rego policies, compiles them, and evaluates authorization
// requests against them. It supports dynamic policy loading, hot-reloading,
// and structured input/output.
package opa

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"go.uber.org/zap"
)

// EvalInput represents the input to a policy evaluation.
type EvalInput struct {
	// The agent's SPIFFE ID
	AgentSpiffeID string `json:"agent_spiffe_id"`
	// The task the agent is performing
	TaskID string `json:"task_id"`
	// The tool the agent wants to use
	Tool string `json:"tool"`
	// The agent's tool scope from the TBIT
	ToolScope []string `json:"tool_scope"`
	// The delegation chain depth
	ChainDepth int `json:"chain_depth"`
	// The maximum allowed chain depth
	MaxChainDepth int `json:"max_chain_depth"`
	// The token's TTL remaining in seconds
	TTLRemaining int64 `json:"ttl_remaining"`
	// Additional context
	Context map[string]interface{} `json:"context,omitempty"`
}

// EvalResult represents the result of a policy evaluation.
type EvalResult struct {
	// Whether the action is allowed
	Allowed bool `json:"allowed"`
	// Reasons for the decision
	Reasons []string `json:"reasons"`
	// Which policies were evaluated
	PoliciesEvaluated []string `json:"policies_evaluated"`
	// Any warnings (non-blocking)
	Warnings []string `json:"warnings,omitempty"`
}

// PolicyModule represents a loaded Rego policy module.
type PolicyModule struct {
	// Unique name of the policy
	Name string `json:"name"`
	// The raw Rego source
	Source string `json:"source"`
	// Description of what this policy enforces
	Description string `json:"description"`
	// Whether this policy is active
	Active bool `json:"active"`
}

// Engine is the OPA policy evaluation engine.
type Engine struct {
	mu       sync.RWMutex
	modules  map[string]*PolicyModule
	compiler *ast.Compiler
	logger   *zap.SugaredLogger
}

// NewEngine creates a new OPA engine.
func NewEngine(logger *zap.SugaredLogger) (*Engine, error) {
	e := &Engine{
		modules: make(map[string]*PolicyModule),
		logger:  logger,
	}

	return e, nil
}

// LoadPolicy loads a Rego policy module.
func (e *Engine) LoadPolicy(name, source, description string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Validate the Rego source compiles
	modules := e.allModuleSources()
	modules[name] = source

	compiler, err := ast.CompileModules(modules)
	if err != nil {
		return fmt.Errorf("policy compilation failed: %w", err)
	}

	e.modules[name] = &PolicyModule{
		Name:        name,
		Source:      source,
		Description: description,
		Active:      true,
	}
	e.compiler = compiler

	e.logger.Infow("policy loaded", "name", name, "description", description)
	return nil
}

// RemovePolicy removes a policy module.
func (e *Engine) RemovePolicy(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if _, exists := e.modules[name]; !exists {
		return fmt.Errorf("policy not found: %s", name)
	}

	delete(e.modules, name)

	// Recompile remaining modules
	modules := e.allModuleSources()
	if len(modules) > 0 {
		compiler, err := ast.CompileModules(modules)
		if err != nil {
			return fmt.Errorf("recompilation failed after removal: %w", err)
		}
		e.compiler = compiler
	} else {
		e.compiler = nil
	}

	e.logger.Infow("policy removed", "name", name)
	return nil
}

// Evaluate evaluates the input against all active policies.
func (e *Engine) Evaluate(ctx context.Context, input EvalInput) (*EvalResult, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	result := &EvalResult{
		Allowed:           true,
		Reasons:           make([]string, 0),
		PoliciesEvaluated: make([]string, 0),
		Warnings:          make([]string, 0),
	}

	if len(e.modules) == 0 {
		result.Reasons = append(result.Reasons, "no policies loaded; default allow")
		return result, nil
	}

	inputMap := map[string]interface{}{
		"agent_spiffe_id": input.AgentSpiffeID,
		"task_id":         input.TaskID,
		"tool":            input.Tool,
		"tool_scope":      input.ToolScope,
		"chain_depth":     input.ChainDepth,
		"max_chain_depth": input.MaxChainDepth,
		"ttl_remaining":   input.TTLRemaining,
		"context":         input.Context,
	}

	for name, module := range e.modules {
		if !module.Active {
			continue
		}

		result.PoliciesEvaluated = append(result.PoliciesEvaluated, name)

		// Determine the query based on the module package
		query := fmt.Sprintf("data.%s", extractPackageName(module.Source))

		r := rego.New(
			rego.Query(query),
			rego.Module(name, module.Source),
			rego.Input(inputMap),
		)

		rs, err := r.Eval(ctx)
		if err != nil {
			e.logger.Warnw("policy evaluation error",
				"policy", name,
				"error", err,
			)
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("policy %s evaluation error: %v", name, err))
			continue
		}

		// Process the result
		for _, r := range rs {
			for _, expr := range r.Expressions {
				if resultMap, ok := expr.Value.(map[string]interface{}); ok {
					if allow, ok := resultMap["allow"]; ok {
						if allowBool, ok := allow.(bool); ok && !allowBool {
							result.Allowed = false
							if reason, ok := resultMap["reason"]; ok {
								result.Reasons = append(result.Reasons,
									fmt.Sprintf("[%s] %v", name, reason))
							} else {
								result.Reasons = append(result.Reasons,
									fmt.Sprintf("[%s] denied", name))
							}
						}
					}

					if deny, ok := resultMap["deny"]; ok {
						if denyBool, ok := deny.(bool); ok && denyBool {
							result.Allowed = false
							result.Reasons = append(result.Reasons,
								fmt.Sprintf("[%s] explicitly denied", name))
						}
					}

					if warnings, ok := resultMap["warnings"]; ok {
						if warningList, ok := warnings.([]interface{}); ok {
							for _, w := range warningList {
								result.Warnings = append(result.Warnings,
									fmt.Sprintf("[%s] %v", name, w))
							}
						}
					}
				}
			}
		}
	}

	if result.Allowed && len(result.Reasons) == 0 {
		result.Reasons = append(result.Reasons, "all policies passed")
	}

	e.logger.Debugw("policy evaluation complete",
		"allowed", result.Allowed,
		"policies_evaluated", len(result.PoliciesEvaluated),
		"agent", input.AgentSpiffeID,
		"tool", input.Tool,
	)

	return result, nil
}

// ListPolicies returns all loaded policies.
func (e *Engine) ListPolicies() []*PolicyModule {
	e.mu.RLock()
	defer e.mu.RUnlock()

	policies := make([]*PolicyModule, 0, len(e.modules))
	for _, m := range e.modules {
		policies = append(policies, m)
	}
	return policies
}

// GetPolicy returns a specific policy by name.
func (e *Engine) GetPolicy(name string) (*PolicyModule, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	m, exists := e.modules[name]
	if !exists {
		return nil, fmt.Errorf("policy not found: %s", name)
	}
	return m, nil
}

// SetPolicyActive enables or disables a policy.
func (e *Engine) SetPolicyActive(name string, active bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	m, exists := e.modules[name]
	if !exists {
		return fmt.Errorf("policy not found: %s", name)
	}

	m.Active = active
	e.logger.Infow("policy active state changed", "name", name, "active", active)
	return nil
}

// LoadDefaultPolicies loads the built-in SIGIL security policies.
func (e *Engine) LoadDefaultPolicies() error {
	// Scope enforcement policy
	scopePolicy := `
package sigil.scope

import rego.v1

default allow := true
default deny := false

result := {
	"allow": allow,
	"deny": deny,
	"reason": reason,
	"warnings": warnings,
}

reason := msg if {
	deny
	msg := "tool not in agent's scope"
}

reason := "allowed" if {
	allow
	not deny
}

deny if {
	not tool_in_scope
}

tool_in_scope if {
	some scope in input.tool_scope
	scope == input.tool
}

tool_in_scope if {
	some scope in input.tool_scope
	scope == "*"
}

tool_in_scope if {
	some scope in input.tool_scope
	endswith(scope, ".*")
	prefix := trim_suffix(scope, ".*")
	startswith(input.tool, prefix)
}

warnings := w if {
	w := [msg |
		input.ttl_remaining < 30
		msg := sprintf("token expires in %d seconds", [input.ttl_remaining])
	]
}
`

	if err := e.LoadPolicy("sigil.scope", scopePolicy,
		"Enforces that tool invocations are within the agent's TBIT scope"); err != nil {
		return fmt.Errorf("failed to load scope policy: %w", err)
	}

	// Chain depth policy
	chainPolicy := `
package sigil.chain

import rego.v1

default allow := true
default deny := false

result := {
	"allow": allow,
	"deny": deny,
	"reason": reason,
	"warnings": warnings,
}

reason := msg if {
	deny
	msg := sprintf("chain depth %d exceeds maximum %d", [input.chain_depth, input.max_chain_depth])
}

reason := "allowed" if {
	allow
	not deny
}

deny if {
	input.chain_depth > input.max_chain_depth
}

warnings := w if {
	w := [msg |
		input.chain_depth > input.max_chain_depth - 2
		msg := sprintf("chain depth %d approaching maximum %d", [input.chain_depth, input.max_chain_depth])
	]
}
`

	if err := e.LoadPolicy("sigil.chain", chainPolicy,
		"Enforces maximum delegation chain depth"); err != nil {
		return fmt.Errorf("failed to load chain policy: %w", err)
	}

	// Agent type restrictions
	agentPolicy := `
package sigil.agent

import rego.v1

default allow := true
default deny := false

result := {
	"allow": allow,
	"deny": deny,
	"reason": reason,
	"warnings": warnings,
}

reason := msg if {
	deny
	msg := "agent type restrictions violated"
}

reason := "allowed" if {
	allow
	not deny
}

deny if {
	# Security agents should not have write access to code
	contains(input.agent_spiffe_id, "/security/")
	startswith(input.tool, "code.write")
}

deny if {
	# Reviewer agents should not deploy
	contains(input.agent_spiffe_id, "/reviewer/")
	startswith(input.tool, "deploy.")
}

warnings := []
`

	if err := e.LoadPolicy("sigil.agent", agentPolicy,
		"Enforces agent-type-specific restrictions"); err != nil {
		return fmt.Errorf("failed to load agent policy: %w", err)
	}

	e.logger.Info("default SIGIL policies loaded")
	return nil
}

// helper: extract the package name from Rego source
func extractPackageName(source string) string {
	for _, line := range strings.Split(source, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			return strings.TrimPrefix(trimmed, "package ")
		}
	}
	return "unknown"
}

// helper: get all module sources as a map
func (e *Engine) allModuleSources() map[string]string {
	sources := make(map[string]string, len(e.modules))
	for name, m := range e.modules {
		sources[name] = m.Source
	}
	return sources
}
