package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// APIClient talks to a running REartex HTTP server with automatic JWT login
// and transparent 401 re-authentication when username/password are configured.
type APIClient struct {
	baseURL string
	user    string
	pass    string
	http    *http.Client

	mu    sync.Mutex
	token string
}

func NewAPIClient(baseURL, token, user, pass string) *APIClient {
	return &APIClient{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:   strings.TrimSpace(token),
		user:    strings.TrimSpace(user),
		pass:    pass,
		http: &http.Client{
			Transport: &http.Transport{
				Proxy: nil, // always talk directly to local/configured REartex host
			},
			Timeout: 90 * time.Second,
		},
	}
}

func (c *APIClient) ensureToken(ctx context.Context, forceRefresh bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !forceRefresh && c.token != "" {
		return c.token, nil
	}
	if c.user == "" || c.pass == "" {
		if c.token != "" {
			return c.token, nil
		}
		return "", fmt.Errorf("REartex authentication not configured: set ARTEX_TOKEN or both ARTEX_USER and ARTEX_PASS")
	}
	bodyBytes, _ := json.Marshal(map[string]string{
		"username": c.user,
		"password": c.pass,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/auth/login", bytes.NewReader(bodyBytes))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("login request to %s failed: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("login failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || strings.TrimSpace(out.Token) == "" {
		return "", fmt.Errorf("login succeeded without returning token")
	}
	c.token = strings.TrimSpace(out.Token)
	return c.token, nil
}

// Do performs an authenticated HTTP request against REartex.
func (c *APIClient) Do(ctx context.Context, method, path string, payload any, timeout time.Duration) (int, []byte, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("marshal request payload: %w", err)
		}
	}

	attempt := func(forceRefresh bool) (int, []byte, error) {
		tok, err := c.ensureToken(reqCtx, forceRefresh)
		if err != nil {
			return 0, nil, err
		}
		var rdr io.Reader
		if bodyBytes != nil {
			rdr = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(reqCtx, method, c.baseURL+path, rdr)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if rErr != nil {
			return resp.StatusCode, nil, rErr
		}
		return resp.StatusCode, raw, nil
	}

	status, raw, err := attempt(false)
	if err == nil && status == http.StatusUnauthorized && c.user != "" && c.pass != "" {
		return attempt(true)
	}
	return status, raw, err
}
