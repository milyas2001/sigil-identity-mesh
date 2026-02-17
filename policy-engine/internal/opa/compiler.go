// Package opa provides the NL-to-Rego compiler that uses Claude API
// to translate natural language policy descriptions into Rego rules.
package opa

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"
)

// Compiler translates natural language policy descriptions to OPA Rego.
type Compiler struct {
	apiKey   string
	endpoint string
	client   *http.Client
	logger   *zap.SugaredLogger
}

// CompileRequest is a request to compile NL to Rego.
type CompileRequest struct {
	// Natural language description of the policy
	Description string `json:"description"`
	// Package name for the generated Rego module
	PackageName string `json:"package_name"`
	// Optional examples to guide the generation
	Examples []string `json:"examples,omitempty"`
}

// CompileResult is the result of a NL-to-Rego compilation.
type CompileResult struct {
	// The generated Rego source code
	RegoSource string `json:"rego_source"`
	// Explanation of the generated policy
	Explanation string `json:"explanation"`
	// Confidence score (0.0 - 1.0)
	Confidence float64 `json:"confidence"`
	// Any caveats or limitations
	Caveats []string `json:"caveats,omitempty"`
	// Whether the result was generated from a template (no API call)
	FromTemplate bool `json:"from_template"`
}

// claudeMessage represents a message in the Claude API format.
type claudeMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// claudeRequest is the request body for the Claude API.
type claudeRequest struct {
	Model     string          `json:"model"`
	MaxTokens int             `json:"max_tokens"`
	System    string          `json:"system"`
	Messages  []claudeMessage `json:"messages"`
}

// claudeResponse is the response from the Claude API.
type claudeResponse struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StopReason string `json:"stop_reason"`
}

// NewCompiler creates a new NL-to-Rego compiler.
func NewCompiler(apiKey, endpoint string, logger *zap.SugaredLogger) *Compiler {
	return &Compiler{
		apiKey:   apiKey,
		endpoint: endpoint,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
		logger: logger,
	}
}

// Compile translates a natural language policy description to Rego.
func (c *Compiler) Compile(ctx context.Context, req CompileRequest) (*CompileResult, error) {
	// If no API key is configured, use template-based generation
	if c.apiKey == "" {
		c.logger.Warn("no Claude API key configured; using template-based generation")
		return c.templateCompile(req)
	}

	return c.llmCompile(ctx, req)
}

// llmCompile uses the Claude API to generate Rego from natural language.
func (c *Compiler) llmCompile(ctx context.Context, req CompileRequest) (*CompileResult, error) {
	systemPrompt := `You are a security policy expert that translates natural language policy descriptions into OPA Rego rules for the SIGIL AI agent authorization system.

The SIGIL system uses these input fields:
- input.agent_spiffe_id: string - The SPIFFE ID of the agent (format: spiffe://sigil.mesh/agent/<type>/<instance>)
- input.task_id: string - The task identifier
- input.tool: string - The tool being invoked (format: category.action, e.g., "code.read", "network.connect")
- input.tool_scope: array of strings - The tools the agent is authorized to use
- input.chain_depth: integer - Current delegation chain depth
- input.max_chain_depth: integer - Maximum allowed chain depth
- input.ttl_remaining: integer - Seconds until token expires
- input.context: object - Additional context

Generate a complete, valid Rego module with:
1. A package declaration using the provided package name
2. import rego.v1 for modern Rego syntax
3. A default allow := true
4. A default deny := false
5. A result object with allow, deny, reason, and warnings
6. The specific deny rules based on the natural language description
7. A warnings array for non-critical issues

Output ONLY the Rego source code between <rego> and </rego> tags, followed by an explanation between <explanation> and </explanation> tags.`

	userPrompt := fmt.Sprintf(
		"Generate a Rego policy module for package '%s' that implements this policy:\n\n%s",
		req.PackageName,
		req.Description,
	)

	if len(req.Examples) > 0 {
		userPrompt += "\n\nExamples of similar policies:\n"
		for _, ex := range req.Examples {
			userPrompt += "- " + ex + "\n"
		}
	}

	claudeReq := claudeRequest{
		Model:     "claude-sonnet-4-20250514",
		MaxTokens: 2048,
		System:    systemPrompt,
		Messages: []claudeMessage{
			{Role: "user", Content: userPrompt},
		},
	}

	body, err := json.Marshal(claudeReq)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", c.apiKey)
	httpReq.Header.Set("anthropic-version", "2023-06-01")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("Claude API request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("Claude API error (status %d): %s", resp.StatusCode, string(respBody))
	}

	var claudeResp claudeResponse
	if err := json.NewDecoder(resp.Body).Decode(&claudeResp); err != nil {
		return nil, fmt.Errorf("failed to decode Claude response: %w", err)
	}

	if len(claudeResp.Content) == 0 {
		return nil, fmt.Errorf("empty response from Claude API")
	}

	responseText := claudeResp.Content[0].Text

	// Extract Rego source
	regoSource := extractBetween(responseText, "<rego>", "</rego>")
	if regoSource == "" {
		// Try to find a code block
		regoSource = extractBetween(responseText, "```rego", "```")
		if regoSource == "" {
			regoSource = extractBetween(responseText, "```", "```")
		}
	}

	if regoSource == "" {
		return nil, fmt.Errorf("could not extract Rego source from Claude response")
	}

	explanation := extractBetween(responseText, "<explanation>", "</explanation>")
	if explanation == "" {
		explanation = "Policy generated from natural language description."
	}

	c.logger.Infow("NL-to-Rego compilation complete",
		"package", req.PackageName,
		"source_length", len(regoSource),
	)

	return &CompileResult{
		RegoSource:   strings.TrimSpace(regoSource),
		Explanation:  strings.TrimSpace(explanation),
		Confidence:   0.85,
		FromTemplate: false,
	}, nil
}

// templateCompile generates Rego from templates when no API key is available.
func (c *Compiler) templateCompile(req CompileRequest) (*CompileResult, error) {
	desc := strings.ToLower(req.Description)

	var regoSource string

	switch {
	case strings.Contains(desc, "rate limit") || strings.Contains(desc, "rate-limit"):
		regoSource = generateRateLimitPolicy(req.PackageName)

	case strings.Contains(desc, "time") || strings.Contains(desc, "hours") || strings.Contains(desc, "business"):
		regoSource = generateTimePolicy(req.PackageName)

	case strings.Contains(desc, "scope") || strings.Contains(desc, "permission"):
		regoSource = generateScopePolicy(req.PackageName)

	case strings.Contains(desc, "deny") || strings.Contains(desc, "block") || strings.Contains(desc, "restrict"):
		regoSource = generateDenyPolicy(req.PackageName, req.Description)

	default:
		regoSource = generateDefaultPolicy(req.PackageName, req.Description)
	}

	return &CompileResult{
		RegoSource:   regoSource,
		Explanation:  fmt.Sprintf("Template-based policy for: %s", req.Description),
		Confidence:   0.6,
		Caveats:      []string{"Generated from template; may need manual refinement"},
		FromTemplate: true,
	}, nil
}

// Template generators

func generateRateLimitPolicy(pkg string) string {
	return fmt.Sprintf(`package %s

import rego.v1

default allow := true
default deny := false

result := {
	"allow": allow,
	"deny": deny,
	"reason": reason,
	"warnings": warnings,
}

reason := "allowed" if {
	allow
	not deny
}

reason := "rate limit policy active" if {
	deny
}

# Placeholder: in production, integrate with a rate counter
deny if {
	input.context.request_count > 100
}

warnings := []
`, pkg)
}

func generateTimePolicy(pkg string) string {
	return fmt.Sprintf(`package %s

import rego.v1

default allow := true
default deny := false

result := {
	"allow": allow,
	"deny": deny,
	"reason": reason,
	"warnings": warnings,
}

reason := "allowed" if {
	allow
	not deny
}

reason := "outside allowed time window" if {
	deny
}

deny if {
	input.context.hour < 6
}

deny if {
	input.context.hour > 22
}

warnings := []
`, pkg)
}

func generateScopePolicy(pkg string) string {
	return fmt.Sprintf(`package %s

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
	msg := sprintf("tool '%%s' not in scope", [input.tool])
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

warnings := []
`, pkg)
}

func generateDenyPolicy(pkg, description string) string {
	return fmt.Sprintf(`package %s

import rego.v1

default allow := true
default deny := false

# Policy: %s

result := {
	"allow": allow,
	"deny": deny,
	"reason": reason,
	"warnings": warnings,
}

reason := "policy restriction active" if {
	deny
}

reason := "allowed" if {
	allow
	not deny
}

# TODO: Implement specific deny conditions based on:
# %s

warnings := []
`, pkg, description, description)
}

func generateDefaultPolicy(pkg, description string) string {
	return fmt.Sprintf(`package %s

import rego.v1

default allow := true
default deny := false

# Policy: %s

result := {
	"allow": allow,
	"deny": deny,
	"reason": reason,
	"warnings": warnings,
}

reason := "allowed" if {
	allow
	not deny
}

reason := "denied by policy" if {
	deny
}

# TODO: Implement conditions based on:
# %s

warnings := []
`, pkg, description, description)
}

// extractBetween extracts text between two delimiters.
func extractBetween(text, start, end string) string {
	startIdx := strings.Index(text, start)
	if startIdx == -1 {
		return ""
	}
	startIdx += len(start)

	endIdx := strings.Index(text[startIdx:], end)
	if endIdx == -1 {
		return ""
	}

	return text[startIdx : startIdx+endIdx]
}
