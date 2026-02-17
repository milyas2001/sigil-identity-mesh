// Package api provides HTTP handler implementations.
package api

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/sigil-mesh/sigil/policy-engine/internal/opa"
)

// healthCheck returns service health status.
func (h *Handler) healthCheck(w http.ResponseWriter, r *http.Request) {
	h.respondJSON(w, http.StatusOK, map[string]interface{}{
		"status":   "healthy",
		"service":  "sigil-policy-engine",
		"version":  "0.1.0",
		"policies": len(h.engine.ListPolicies()),
	})
}

// CreatePolicyRequest is the request body for creating a policy.
type CreatePolicyRequest struct {
	Name        string `json:"name"`
	Source      string `json:"source"`
	Description string `json:"description"`
}

// listPolicies returns all loaded policies.
func (h *Handler) listPolicies(w http.ResponseWriter, r *http.Request) {
	policies := h.manager.ListPolicies()
	h.respondJSON(w, http.StatusOK, map[string]interface{}{
		"policies": policies,
		"count":    len(policies),
	})
}

// createPolicy creates a new policy from Rego source.
func (h *Handler) createPolicy(w http.ResponseWriter, r *http.Request) {
	var req CreatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Name == "" {
		h.respondError(w, http.StatusBadRequest, "name is required")
		return
	}

	if req.Source == "" {
		h.respondError(w, http.StatusBadRequest, "source is required")
		return
	}

	if err := h.manager.CreatePolicy(req.Name, req.Source, req.Description); err != nil {
		h.respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.respondJSON(w, http.StatusCreated, map[string]interface{}{
		"name":    req.Name,
		"message": "policy created successfully",
	})
}

// getPolicy returns a specific policy.
func (h *Handler) getPolicy(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]

	policy, err := h.manager.GetPolicy(name)
	if err != nil {
		h.respondError(w, http.StatusNotFound, err.Error())
		return
	}

	h.respondJSON(w, http.StatusOK, policy)
}

// deletePolicy removes a policy.
func (h *Handler) deletePolicy(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]

	if err := h.manager.DeletePolicy(name); err != nil {
		h.respondError(w, http.StatusNotFound, err.Error())
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]string{
		"message": "policy deleted",
		"name":    name,
	})
}

// TogglePolicyRequest is the request body for toggling a policy.
type TogglePolicyRequest struct {
	Active bool `json:"active"`
}

// togglePolicy enables or disables a policy.
func (h *Handler) togglePolicy(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]

	var req TogglePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := h.manager.TogglePolicy(name, req.Active); err != nil {
		h.respondError(w, http.StatusNotFound, err.Error())
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]interface{}{
		"name":   name,
		"active": req.Active,
	})
}

// EvaluateRequest is the request body for policy evaluation.
type EvaluateRequest struct {
	AgentSpiffeID string                 `json:"agent_spiffe_id"`
	TaskID        string                 `json:"task_id"`
	Tool          string                 `json:"tool"`
	ToolScope     []string               `json:"tool_scope"`
	ChainDepth    int                    `json:"chain_depth"`
	MaxChainDepth int                    `json:"max_chain_depth"`
	TTLRemaining  int64                  `json:"ttl_remaining"`
	Context       map[string]interface{} `json:"context,omitempty"`
}

// evaluate runs policy evaluation against the loaded policies.
func (h *Handler) evaluate(w http.ResponseWriter, r *http.Request) {
	var req EvaluateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.AgentSpiffeID == "" {
		h.respondError(w, http.StatusBadRequest, "agent_spiffe_id is required")
		return
	}

	input := opa.EvalInput{
		AgentSpiffeID: req.AgentSpiffeID,
		TaskID:        req.TaskID,
		Tool:          req.Tool,
		ToolScope:     req.ToolScope,
		ChainDepth:    req.ChainDepth,
		MaxChainDepth: req.MaxChainDepth,
		TTLRemaining:  req.TTLRemaining,
		Context:       req.Context,
	}

	result, err := h.manager.EvaluateAccess(r.Context(), input)
	if err != nil {
		h.respondError(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.respondJSON(w, http.StatusOK, result)
}

// CompileNLRequest is the request body for NL-to-Rego compilation.
type CompileNLRequest struct {
	Description string   `json:"description"`
	PackageName string   `json:"package_name"`
	Examples    []string `json:"examples,omitempty"`
	// Whether to also load the generated policy
	AutoLoad bool `json:"auto_load"`
}

// compile translates natural language to Rego.
func (h *Handler) compile(w http.ResponseWriter, r *http.Request) {
	var req CompileNLRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Description == "" {
		h.respondError(w, http.StatusBadRequest, "description is required")
		return
	}

	if req.PackageName == "" {
		req.PackageName = "sigil.custom.generated"
	}

	if req.AutoLoad {
		// Use the manager to compile and load
		result, err := h.manager.CreatePolicyFromNL(r.Context(), req.PackageName, req.Description)
		if err != nil {
			h.respondError(w, http.StatusInternalServerError, err.Error())
			return
		}

		h.respondJSON(w, http.StatusCreated, map[string]interface{}{
			"result":  result,
			"loaded":  true,
			"message": "policy compiled and loaded",
		})
		return
	}

	// Just compile without loading
	result, err := h.compiler.Compile(r.Context(), opa.CompileRequest{
		Description: req.Description,
		PackageName: req.PackageName,
		Examples:    req.Examples,
	})
	if err != nil {
		h.respondError(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]interface{}{
		"result": result,
		"loaded": false,
	})
}
