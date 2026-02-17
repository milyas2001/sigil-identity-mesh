// Package main provides the entry point for the SIGIL Policy Engine.
//
// The Policy Engine combines OPA (Open Policy Agent) Rego evaluation with
// an LLM-powered natural language to Rego compiler. It exposes an HTTP API
// for policy evaluation, management, and NL-to-Rego translation.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	"go.uber.org/zap"

	"github.com/sigil-mesh/sigil/policy-engine/internal/api"
	"github.com/sigil-mesh/sigil/policy-engine/internal/opa"
	"github.com/sigil-mesh/sigil/policy-engine/internal/policy"
)

// Config holds the service configuration.
type Config struct {
	ListenAddr     string `json:"listen_addr"`
	ClaudeAPIKey   string `json:"-"`
	ClaudeEndpoint string `json:"claude_endpoint"`
	LogLevel       string `json:"log_level"`
}

func loadConfig() Config {
	return Config{
		ListenAddr:     getEnv("SIGIL_POLICY_ADDR", ":8081"),
		ClaudeAPIKey:   getEnv("ANTHROPIC_API_KEY", ""),
		ClaudeEndpoint: getEnv("CLAUDE_ENDPOINT", "https://api.anthropic.com/v1/messages"),
		LogLevel:       getEnv("SIGIL_LOG_LEVEL", "info"),
	}
}

func getEnv(key, fallback string) string {
	if val, ok := os.LookupEnv(key); ok {
		return val
	}
	return fallback
}

func main() {
	// Initialize logger
	logger, err := zap.NewProduction()
	if err != nil {
		log.Fatalf("failed to initialize logger: %v", err)
	}
	defer logger.Sync()

	sugar := logger.Sugar()

	cfg := loadConfig()
	sugar.Infow("starting SIGIL Policy Engine",
		"listen_addr", cfg.ListenAddr,
		"claude_endpoint", cfg.ClaudeEndpoint,
	)

	// Initialize the OPA engine
	engine, err := opa.NewEngine(sugar)
	if err != nil {
		sugar.Fatalf("failed to initialize OPA engine: %v", err)
	}

	// Load default SIGIL policies
	if err := engine.LoadDefaultPolicies(); err != nil {
		sugar.Warnw("failed to load default policies", "error", err)
	}

	// Initialize the NL-to-Rego compiler
	compiler := opa.NewCompiler(cfg.ClaudeAPIKey, cfg.ClaudeEndpoint, sugar)

	// Initialize the policy store
	store := policy.NewStore(sugar)

	// Initialize the policy manager
	manager := policy.NewManager(engine, compiler, store, sugar)

	// Set up HTTP server
	router := mux.NewRouter()
	apiHandler := api.NewHandler(manager, engine, compiler, sugar)
	apiHandler.RegisterRoutes(router)

	server := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Start server in a goroutine
	go func() {
		sugar.Infow("SIGIL Policy Engine listening", "addr", cfg.ListenAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			sugar.Fatalf("server failed: %v", err)
		}
	}()

	// Wait for interrupt signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	sig := <-quit
	sugar.Infow("shutting down", "signal", sig.String())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		sugar.Fatalf("server shutdown failed: %v", err)
	}

	sugar.Info("SIGIL Policy Engine stopped")
}

func init() {
	// Print banner on startup
	fmt.Println(`
  ____  ___ ____ ___ _
 / ___|/_ _/ ___|_ _| |
 \___ \ | | |  _ | || |
  ___) || | |_| || || |___
 |____/|___\____|___|_____|
  Policy Engine v0.1.0
	`)
}

// Ensure json import is used.
var _ = json.Marshal
