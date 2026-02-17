// Package api provides the HTTP API server for the SIGIL Policy Engine.
package api

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"
	"go.uber.org/zap"

	"github.com/sigil-mesh/sigil/policy-engine/internal/opa"
	"github.com/sigil-mesh/sigil/policy-engine/internal/policy"
)

// Handler handles HTTP API requests for the policy engine.
type Handler struct {
	manager  *policy.Manager
	engine   *opa.Engine
	compiler *opa.Compiler
	logger   *zap.SugaredLogger
}

// NewHandler creates a new API handler.
func NewHandler(manager *policy.Manager, engine *opa.Engine, compiler *opa.Compiler, logger *zap.SugaredLogger) *Handler {
	return &Handler{
		manager:  manager,
		engine:   engine,
		compiler: compiler,
		logger:   logger,
	}
}

// RegisterRoutes sets up the HTTP routes.
func (h *Handler) RegisterRoutes(r *mux.Router) {
	api := r.PathPrefix("/api/v1").Subrouter()
	api.Use(h.loggingMiddleware)
	api.Use(h.corsMiddleware)

	// Health check
	api.HandleFunc("/health", h.healthCheck).Methods("GET")

	// Policy management
	api.HandleFunc("/policies", h.listPolicies).Methods("GET")
	api.HandleFunc("/policies", h.createPolicy).Methods("POST")
	api.HandleFunc("/policies/{name}", h.getPolicy).Methods("GET")
	api.HandleFunc("/policies/{name}", h.deletePolicy).Methods("DELETE")
	api.HandleFunc("/policies/{name}/toggle", h.togglePolicy).Methods("POST")

	// Policy evaluation
	api.HandleFunc("/evaluate", h.evaluate).Methods("POST")

	// NL-to-Rego compilation
	api.HandleFunc("/compile", h.compile).Methods("POST")
}

func (h *Handler) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.logger.Infow("request",
			"method", r.Method,
			"path", r.URL.Path,
			"remote", r.RemoteAddr,
		)
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (h *Handler) respondJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func (h *Handler) respondError(w http.ResponseWriter, status int, message string) {
	h.respondJSON(w, status, map[string]string{"error": message})
}
