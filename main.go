// hax-plugin-1password is a Hyperax MCP plugin that provides secret management
// via the 1Password Connect REST API. It exposes standard secret provider tools
// (get, set, delete, list, rotate, health) over JSON-RPC 2.0 on stdin/stdout.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// --- 1Password Connect API types ---

type opVaultRef struct {
	ID string `json:"id"`
}

type opField struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Purpose string `json:"purpose,omitempty"`
	Type    string `json:"type"`
	Value   string `json:"value"`
}

type opItem struct {
	ID       string     `json:"id,omitempty"`
	Vault    opVaultRef `json:"vault"`
	Title    string     `json:"title"`
	Category string     `json:"category"`
	Fields   []opField  `json:"fields,omitempty"`
}

// --- Provider ---

type provider struct {
	connectHost string
	token       string
	vaultUUID   string
	client      *http.Client
}

func newProvider() (*provider, error) {
	host := os.Getenv("OP_CONNECT_HOST")
	token := os.Getenv("OP_CONNECT_TOKEN")
	vault := os.Getenv("OP_VAULT_UUID")
	if host == "" {
		return nil, fmt.Errorf("OP_CONNECT_HOST is required")
	}
	if token == "" {
		return nil, fmt.Errorf("OP_CONNECT_TOKEN is required")
	}
	if vault == "" {
		return nil, fmt.Errorf("OP_VAULT_UUID is required")
	}
	return &provider{
		connectHost: host,
		token:       token,
		vaultUUID:   vault,
		client:      &http.Client{Timeout: 15 * time.Second},
	}, nil
}

func (p *provider) itemTitle(scope, key string) string { return scope + "/" + key }

func (p *provider) doRequest(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.connectHost+path, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return p.client.Do(req)
}

func (p *provider) findItemByTitle(ctx context.Context, title string) (*opItem, error) {
	path := fmt.Sprintf("/v1/vaults/%s/items?filter=title eq \"%s\"", p.vaultUUID, title)
	resp, err := p.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("find: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("find: status %d", resp.StatusCode)
	}
	var items []opItem
	if err := json.NewDecoder(resp.Body).Decode(&items); err != nil {
		return nil, fmt.Errorf("find decode: %w", err)
	}
	if len(items) == 0 {
		return nil, nil
	}
	return p.getItem(ctx, items[0].ID)
}

func (p *provider) getItem(ctx context.Context, itemID string) (*opItem, error) {
	path := fmt.Sprintf("/v1/vaults/%s/items/%s", p.vaultUUID, itemID)
	resp, err := p.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("get item: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get item: status %d", resp.StatusCode)
	}
	var item opItem
	if err := json.NewDecoder(resp.Body).Decode(&item); err != nil {
		return nil, fmt.Errorf("get item decode: %w", err)
	}
	return &item, nil
}

func (p *provider) createItem(ctx context.Context, item *opItem) error {
	payload, err := json.Marshal(item)
	if err != nil {
		return fmt.Errorf("create marshal: %w", err)
	}
	path := fmt.Sprintf("/v1/vaults/%s/items", p.vaultUUID)
	resp, err := p.doRequest(ctx, http.MethodPost, path, payload)
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("create: status %d", resp.StatusCode)
	}
	return nil
}

func (p *provider) updateItem(ctx context.Context, item *opItem) error {
	payload, err := json.Marshal(item)
	if err != nil {
		return fmt.Errorf("update marshal: %w", err)
	}
	path := fmt.Sprintf("/v1/vaults/%s/items/%s", p.vaultUUID, item.ID)
	resp, err := p.doRequest(ctx, http.MethodPut, path, payload)
	if err != nil {
		return fmt.Errorf("update: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("update: status %d", resp.StatusCode)
	}
	return nil
}

func (p *provider) deleteItem(ctx context.Context, itemID string) error {
	path := fmt.Sprintf("/v1/vaults/%s/items/%s", p.vaultUUID, itemID)
	resp, err := p.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("delete: status %d", resp.StatusCode)
	}
	return nil
}

func (p *provider) listItems(ctx context.Context) ([]opItem, error) {
	path := fmt.Sprintf("/v1/vaults/%s/items", p.vaultUUID)
	resp, err := p.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list: status %d", resp.StatusCode)
	}
	var items []opItem
	if err := json.NewDecoder(resp.Body).Decode(&items); err != nil {
		return nil, fmt.Errorf("list decode: %w", err)
	}
	return items, nil
}

// --- Tool handlers ---

func (p *provider) getSecret(ctx context.Context, args map[string]string) (string, error) {
	title := p.itemTitle(args["scope"], args["key"])
	item, err := p.findItemByTitle(ctx, title)
	if err != nil {
		return "", err
	}
	if item == nil {
		return "", fmt.Errorf("secret not found: %s in scope %s", args["key"], args["scope"])
	}
	for _, field := range item.Fields {
		if field.Purpose == "PASSWORD" || field.Label == "password" {
			return field.Value, nil
		}
	}
	return "", fmt.Errorf("item %q has no password field", title)
}

func (p *provider) setSecret(ctx context.Context, args map[string]string) error {
	title := p.itemTitle(args["scope"], args["key"])
	existing, err := p.findItemByTitle(ctx, title)
	if err != nil {
		return err
	}
	if existing != nil {
		for i, field := range existing.Fields {
			if field.Purpose == "PASSWORD" || field.Label == "password" {
				existing.Fields[i].Value = args["value"]
				break
			}
		}
		return p.updateItem(ctx, existing)
	}
	newItem := &opItem{
		Vault:    opVaultRef{ID: p.vaultUUID},
		Title:    title,
		Category: "LOGIN",
		Fields: []opField{{
			ID: "password", Label: "password", Purpose: "PASSWORD",
			Type: "CONCEALED", Value: args["value"],
		}},
	}
	return p.createItem(ctx, newItem)
}

func (p *provider) deleteSecret(ctx context.Context, args map[string]string) error {
	title := p.itemTitle(args["scope"], args["key"])
	item, err := p.findItemByTitle(ctx, title)
	if err != nil {
		return err
	}
	if item == nil {
		return fmt.Errorf("secret not found: %s in scope %s", args["key"], args["scope"])
	}
	return p.deleteItem(ctx, item.ID)
}

func (p *provider) listSecrets(ctx context.Context, args map[string]string) ([]string, error) {
	items, err := p.listItems(ctx)
	if err != nil {
		return nil, err
	}
	prefix := args["scope"] + "/"
	var keys []string
	for _, item := range items {
		if strings.HasPrefix(item.Title, prefix) {
			keys = append(keys, strings.TrimPrefix(item.Title, prefix))
		}
	}
	return keys, nil
}

func (p *provider) healthCheck(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.connectHost+"/health", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("health: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health: status %d", resp.StatusCode)
	}
	return nil
}

// --- JSON-RPC / MCP ---

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      *int64      `json:"id,omitempty"`
	Result  interface{} `json:"result,omitempty"`
	Error   *rpcError   `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func textResult(text string) *toolResult {
	return &toolResult{Content: []toolContent{{Type: "text", Text: text}}}
}

func errorResult(msg string) *toolResult {
	return &toolResult{Content: []toolContent{{Type: "text", Text: msg}}, IsError: true}
}

func jsonText(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func main() {
	prov, err := newProvider()
	if err != nil {
		fmt.Fprintf(os.Stderr, "1password plugin init error: %v\n", err)
		os.Exit(1)
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	writer := os.Stdout

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var req jsonRPCRequest
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}

		// Notifications (no ID) — just acknowledge.
		if req.ID == nil {
			continue
		}

		var resp jsonRPCResponse
		resp.JSONRPC = "2.0"
		resp.ID = req.ID

		switch req.Method {
		case "initialize":
			resp.Result = map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				"serverInfo": map[string]interface{}{
					"name":    "hax-plugin-1password",
					"version": "0.1.0",
				},
			}

		case "tools/list":
			resp.Result = map[string]interface{}{
				"tools": []map[string]interface{}{
					{"name": "get_secret", "description": "Retrieve a secret value by key and scope", "inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"key": map[string]string{"type": "string"}, "scope": map[string]string{"type": "string"}}, "required": []string{"key", "scope"}}},
					{"name": "set_secret", "description": "Create or update a secret value", "inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"key": map[string]string{"type": "string"}, "value": map[string]string{"type": "string"}, "scope": map[string]string{"type": "string"}, "access_scope": map[string]string{"type": "string"}}, "required": []string{"key", "value", "scope"}}},
					{"name": "delete_secret", "description": "Remove a secret by key and scope", "inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"key": map[string]string{"type": "string"}, "scope": map[string]string{"type": "string"}}, "required": []string{"key", "scope"}}},
					{"name": "list_secrets", "description": "List all secret keys for a scope", "inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"scope": map[string]string{"type": "string"}}, "required": []string{"scope"}}},
					{"name": "list_secret_entries", "description": "List secret metadata for a scope", "inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"scope": map[string]string{"type": "string"}}, "required": []string{"scope"}}},
					{"name": "get_access_scope", "description": "Get the access scope for a secret", "inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"key": map[string]string{"type": "string"}, "scope": map[string]string{"type": "string"}}, "required": []string{"key", "scope"}}},
					{"name": "update_access_scope", "description": "Update access scope restriction", "inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"key": map[string]string{"type": "string"}, "scope": map[string]string{"type": "string"}, "access_scope": map[string]string{"type": "string"}}, "required": []string{"key", "scope", "access_scope"}}},
					{"name": "rotate_secret", "description": "Replace a secret value atomically", "inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"key": map[string]string{"type": "string"}, "new_value": map[string]string{"type": "string"}, "scope": map[string]string{"type": "string"}}, "required": []string{"key", "new_value", "scope"}}},
					{"name": "health_check", "description": "Check 1Password Connect server health", "inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{}, "required": []string{}}},
				},
			}

		case "tools/call":
			resp.Result = prov.handleToolCall(req.Params)

		default:
			resp.Error = &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)}
		}

		data, _ := json.Marshal(resp)
		data = append(data, '\n')
		_, _ = writer.Write(data)
	}
}

func (p *provider) handleToolCall(params json.RawMessage) *toolResult {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return errorResult(fmt.Sprintf("invalid params: %v", err))
	}

	var args map[string]string
	if err := json.Unmarshal(call.Arguments, &args); err != nil {
		return errorResult(fmt.Sprintf("invalid arguments: %v", err))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	switch call.Name {
	case "get_secret":
		val, err := p.getSecret(ctx, args)
		if err != nil {
			return errorResult(err.Error())
		}
		return textResult(jsonText(map[string]string{"value": val}))

	case "set_secret":
		if err := p.setSecret(ctx, args); err != nil {
			return errorResult(err.Error())
		}
		return textResult(jsonText(map[string]string{"status": "ok"}))

	case "delete_secret":
		if err := p.deleteSecret(ctx, args); err != nil {
			return errorResult(err.Error())
		}
		return textResult(jsonText(map[string]string{"status": "ok"}))

	case "list_secrets":
		keys, err := p.listSecrets(ctx, args)
		if err != nil {
			return errorResult(err.Error())
		}
		return textResult(jsonText(map[string]interface{}{"keys": keys}))

	case "list_secret_entries":
		keys, err := p.listSecrets(ctx, args)
		if err != nil {
			return errorResult(err.Error())
		}
		entries := make([]map[string]string, len(keys))
		for i, k := range keys {
			entries[i] = map[string]string{"key": k, "scope": args["scope"], "access_scope": "global"}
		}
		return textResult(jsonText(map[string]interface{}{"entries": entries}))

	case "get_access_scope":
		return textResult(jsonText(map[string]string{"access_scope": "global"}))

	case "update_access_scope":
		return errorResult("UpdateAccessScope not supported by onepassword provider")

	case "rotate_secret":
		oldVal, err := p.getSecret(ctx, map[string]string{"key": args["key"], "scope": args["scope"]})
		if err != nil {
			return errorResult(err.Error())
		}
		if err := p.setSecret(ctx, map[string]string{"key": args["key"], "value": args["new_value"], "scope": args["scope"]}); err != nil {
			return errorResult(err.Error())
		}
		return textResult(jsonText(map[string]string{"old_value": oldVal}))

	case "health_check":
		if err := p.healthCheck(ctx); err != nil {
			return errorResult(err.Error())
		}
		return textResult(jsonText(map[string]string{"status": "healthy"}))

	default:
		return errorResult(fmt.Sprintf("unknown tool: %s", call.Name))
	}
}
