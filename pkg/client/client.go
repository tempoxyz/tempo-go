package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	methodSendRawTransaction     = "eth_sendRawTransaction"
	methodSendRawTransactionSync = "eth_sendRawTransactionSync"
	defaultTimeout               = 30 * time.Second
	defaultReceiptPollInterval   = 2 * time.Second
)

// Client is a basic HTTP client for interacting with the Tempo blockchain.
type Client struct {
	rpcURL     string
	username   string
	password   string
	headers    map[string]string
	httpClient *http.Client
}

// Option is a functional option for configuring the Client.
type Option func(*Client)

// WithAuth configures basic authentication for the client.
func WithAuth(username, password string) Option {
	return func(c *Client) {
		c.username = username
		c.password = password
	}
}

// WithHeaders sets headers sent with every JSON-RPC request, such as a Tempo
// API key in the tempo-api-key header for the hosted RPC at
// https://api.tempo.xyz/rpc. Later calls add to or replace earlier ones.
// Content-Type is always application/json. net/http sets Host,
// Content-Length, Transfer-Encoding and Trailer itself and ignores them here.
// The headers are not sent on a redirect to another host or from https to
// http, so a secret such as an API key stays with the configured RPC host.
func WithHeaders(headers map[string]string) Option {
	return func(c *Client) {
		if c.headers == nil {
			c.headers = make(map[string]string, len(headers))
		}
		for name, value := range headers {
			// Canonical keys make differently cased names replace each other.
			c.headers[http.CanonicalHeaderKey(name)] = value
		}
	}
}

// WithTimeout configures the HTTP timeout for the client.
func WithTimeout(timeout time.Duration) Option {
	return func(c *Client) {
		c.httpClient.Timeout = timeout
	}
}

// WithHTTPClient configures a custom HTTP client.
func WithHTTPClient(httpClient *http.Client) Option {
	return func(c *Client) {
		c.httpClient = httpClient
	}
}

// New creates a new Tempo RPC client with the given RPC URL.
// Optional configuration can be provided via Option functions.
func New(rpcURL string, opts ...Option) *Client {
	c := &Client{
		rpcURL: rpcURL,
		httpClient: &http.Client{
			Timeout: defaultTimeout,
		},
	}

	for _, opt := range opts {
		opt(c)
	}

	return c
}

// RPCURL returns the RPC URL configured for this client.
func (c *Client) RPCURL() string {
	return c.rpcURL
}

// SignTransaction signs a transaction without broadcasting it.
// Returns the signed transaction as a hex string that can be broadcast later.
// This is useful when you want to sign a transaction but broadcast it through a different channel.
func (c *Client) SignTransaction(ctx context.Context, tx interface{}) (string, error) {
	request := NewJSONRPCRequest(1, "eth_signTransaction", tx)

	response, err := c.sendRequest(ctx, request)
	if err != nil {
		return "", fmt.Errorf("failed to send eth_signTransaction request: %w", err)
	}

	if err := response.CheckError(); err != nil {
		return "", fmt.Errorf("eth_signTransaction: %w", err)
	}

	result, ok := response.Result.(map[string]interface{})
	if !ok {
		// Try as string (some implementations may return the raw hex directly)
		if signedTx, ok := response.Result.(string); ok {
			return signedTx, nil
		}
		return "", fmt.Errorf("unexpected result type: %T", response.Result)
	}

	signedTx, ok := result["raw"].(string)
	if !ok {
		return "", fmt.Errorf("missing 'raw' field in response")
	}

	return signedTx, nil
}

// SendRawTransaction broadcasts a raw transaction to the Tempo network.
// The transaction should be a hex-encoded TempoTransaction starting with prefix "0x76".
func (c *Client) SendRawTransaction(ctx context.Context, serializedTx string) (string, error) {
	return c.SendRawTransactionWithMethod(ctx, methodSendRawTransaction, serializedTx)
}

// SendRawTransactionSync broadcasts a raw transaction synchronously to the Tempo network.
// This waits for the transaction to be included in a block before returning.
func (c *Client) SendRawTransactionSync(ctx context.Context, serializedTx string) (string, error) {
	return c.SendRawTransactionWithMethod(ctx, methodSendRawTransactionSync, serializedTx)
}

// SendRawTransactionWithMethod broadcasts a raw transaction using the specified method.
func (c *Client) SendRawTransactionWithMethod(ctx context.Context, method, serializedTx string) (string, error) {
	request := NewJSONRPCRequest(1, method, serializedTx)

	response, err := c.sendRequest(ctx, request)
	if err != nil {
		return "", fmt.Errorf("failed to send %s request: %w", method, err)
	}

	if err := response.CheckError(); err != nil {
		return "", fmt.Errorf("%s: %w", method, err)
	}

	txHash, ok := response.Result.(string)
	if !ok {
		return "", fmt.Errorf("unexpected result type: %T", response.Result)
	}

	return txHash, nil
}

// SendRequest sends a generic JSON-RPC request to the Tempo network.
func (c *Client) SendRequest(ctx context.Context, method string, params ...interface{}) (*JSONRPCResponse, error) {
	request := NewJSONRPCRequest(1, method, params...)
	return c.sendRequest(ctx, request)
}

func (c *Client) sendRequest(ctx context.Context, request *JSONRPCRequest) (*JSONRPCResponse, error) {
	requestBody, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := c.newHTTPRequest(ctx, requestBody)
	if err != nil {
		return nil, err
	}

	httpResp, err := c.do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send HTTP request: %w", withoutURL(err))
	}
	defer httpResp.Body.Close()

	responseBody, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP error %d: %s", httpResp.StatusCode, string(responseBody))
	}

	var response JSONRPCResponse
	if err := json.Unmarshal(responseBody, &response); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &response, nil
}

// do sends req, keeping the WithHeaders headers off redirects to other hosts
// and https-to-http downgrades:
// net/http forwards custom headers on every redirect and strips only
// Authorization and cookies across hosts.
func (c *Client) do(req *http.Request) (*http.Response, error) {
	if len(c.headers) == 0 {
		return c.httpClient.Do(req)
	}
	httpClient := *c.httpClient
	next := httpClient.CheckRedirect
	host, secure := req.URL.Host, req.URL.Scheme == "https"
	httpClient.CheckRedirect = func(redirect *http.Request, via []*http.Request) error {
		// Drop them on another host or on a downgrade from https to http.
		if redirect.URL.Host != host || (secure && redirect.URL.Scheme != "https") {
			for name := range c.headers {
				redirect.Header.Del(name)
			}
		}
		if next != nil {
			return next(redirect, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return httpClient.Do(req)
}

// newHTTPRequest creates a new HTTP POST request with JSON content type and optional auth.
func (c *Client) newHTTPRequest(ctx context.Context, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", c.rpcURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP request: %w", withoutURL(err))
	}
	for name, value := range c.headers {
		req.Header.Set(name, value)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.username != "" || c.password != "" {
		req.SetBasicAuth(c.username, c.password)
	}
	return req, nil
}

// withoutURL cuts the request URL that net/http names in a *url.Error down to
// its scheme and host, since an RPC URL may hold an API key in its path or
// query. It returns a new *url.Error with the same operation and cause, so
// errors.Is and errors.As still find the *url.Error, a net.Error and causes
// such as context.DeadlineExceeded.
func withoutURL(err error) error {
	if urlErr, ok := err.(*url.Error); ok {
		return &url.Error{Op: urlErr.Op, URL: schemeAndHost(urlErr.URL), Err: urlErr.Err}
	}
	return err
}

// schemeAndHost returns rawURL's scheme and host, or "" when rawURL does not
// parse into both.
func schemeAndHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// parseHexUint64 parses a hex string (with or without 0x prefix) to uint64.
func parseHexUint64(s string) (uint64, error) {
	return strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
}

// GetTransactionCount gets the nonce for an address using the default nonce key (0).
func (c *Client) GetTransactionCount(ctx context.Context, address string) (uint64, error) {
	response, err := c.SendRequest(ctx, "eth_getTransactionCount", address, "pending")
	if err != nil {
		return 0, err
	}
	if err := response.CheckError(); err != nil {
		return 0, err
	}
	nonceHex, ok := response.Result.(string)
	if !ok {
		return 0, fmt.Errorf("unexpected result type: %T", response.Result)
	}
	return parseHexUint64(nonceHex)
}

// getNonceSelector is the function selector for getNonce(address,uint256).
// keccak256("getNonce(address,uint256)")[:4] = 0x89535803
const getNonceSelector = "0x89535803"

// nonceManagerAddress is the Nonce Manager contract address as a string for RPC calls.
const nonceManagerAddress = "0x4e4F4E4345000000000000000000000000000000"

// GetNonce gets the nonce for an address and nonce key using the Nonce Manager contract.
// This is used for Tempo's 2D nonce system which enables parallel transaction submission.
// The nonceKey is a 192-bit value; use nonceKey > 0 for parallel lanes.
// Key 0 is the protocol nonce (use GetTransactionCount instead).
func (c *Client) GetNonce(ctx context.Context, address string, nonceKey *big.Int) (uint64, error) {
	if nonceKey == nil {
		nonceKey = big.NewInt(0)
	}
	// Build the call data: selector + address (32 bytes) + nonceKey (32 bytes)
	addr := strings.TrimPrefix(address, "0x")
	// Pad address to 32 bytes (left-pad with zeros)
	paddedAddr := fmt.Sprintf("%064s", addr)
	// Pad nonceKey to 32 bytes (left-pad with zeros, big-endian hex)
	paddedKey := fmt.Sprintf("%064s", nonceKey.Text(16))

	callData := getNonceSelector + paddedAddr + paddedKey

	callObject := map[string]string{
		"to":   nonceManagerAddress,
		"data": callData,
	}

	response, err := c.SendRequest(ctx, "eth_call", callObject, "latest")
	if err != nil {
		return 0, err
	}
	if err := response.CheckError(); err != nil {
		return 0, err
	}

	resultHex, ok := response.Result.(string)
	if !ok {
		return 0, fmt.Errorf("unexpected result type: %T", response.Result)
	}

	return parseHexUint64(resultHex)
}

// GetBlockNumber gets the current block number.
// This is a useful proxy for making sure that the RPC is responsive.
func (c *Client) GetBlockNumber(ctx context.Context) (uint64, error) {
	response, err := c.SendRequest(ctx, "eth_blockNumber")
	if err != nil {
		return 0, err
	}
	if err := response.CheckError(); err != nil {
		return 0, err
	}
	blockNumHex, ok := response.Result.(string)
	if !ok {
		return 0, fmt.Errorf("unexpected result type: %T", response.Result)
	}
	return parseHexUint64(blockNumHex)
}

// GetTransactionReceipt fetches a receipt by transaction hash.
// It returns nil when the transaction has not been mined yet.
func (c *Client) GetTransactionReceipt(ctx context.Context, txHash string) (map[string]interface{}, error) {
	response, err := c.SendRequest(ctx, "eth_getTransactionReceipt", txHash)
	if err != nil {
		return nil, err
	}
	if err := response.CheckError(); err != nil {
		return nil, err
	}
	if response.Result == nil {
		return nil, nil
	}
	receipt, ok := response.Result.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected result type: %T", response.Result)
	}
	if len(receipt) == 0 {
		return nil, nil
	}
	return receipt, nil
}

// WaitForReceipt polls until a transaction receipt is available or the context expires.
// If pollInterval is zero or negative, a default interval is used.
func (c *Client) WaitForReceipt(ctx context.Context, txHash string, pollInterval time.Duration) (map[string]interface{}, error) {
	if pollInterval <= 0 {
		pollInterval = defaultReceiptPollInterval
	}
	for {
		receipt, err := c.GetTransactionReceipt(ctx, txHash)
		if err != nil {
			return nil, err
		}
		if receipt != nil {
			return receipt, nil
		}

		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// GetChainID gets the chain ID from the connected node.
func (c *Client) GetChainID(ctx context.Context) (uint64, error) {
	response, err := c.SendRequest(ctx, "eth_chainId")
	if err != nil {
		return 0, err
	}
	if err := response.CheckError(); err != nil {
		return 0, err
	}
	chainIDHex, ok := response.Result.(string)
	if !ok {
		return 0, fmt.Errorf("unexpected result type: %T", response.Result)
	}
	return parseHexUint64(chainIDHex)
}

// SendBatch sends a batch of JSON-RPC requests to the Tempo network.
// This is more efficient than sending multiple individual requests.
// All requests are sent in a single HTTP request to reduce network overhead.
//
// Example:
//
//	batch := client.NewBatchRequest()
//	batch.Add("eth_blockNumber").
//	     Add("eth_getBalance", "0x...", "latest")
//	responses, err := client.SendBatch(ctx, batch)
func (c *Client) SendBatch(ctx context.Context, batch *BatchRequest) ([]*JSONRPCResponse, error) {
	if batch.Len() == 0 {
		return []*JSONRPCResponse{}, nil
	}

	requestBody, err := json.Marshal(batch.Requests())
	if err != nil {
		return nil, fmt.Errorf("failed to marshal batch request: %w", err)
	}

	httpReq, err := c.newHTTPRequest(ctx, requestBody)
	if err != nil {
		return nil, err
	}

	httpResp, err := c.do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send batch request: %w", withoutURL(err))
	}
	defer httpResp.Body.Close()

	responseBody, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read batch response body: %w", err)
	}

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP error %d: %s", httpResp.StatusCode, string(responseBody))
	}

	var responses []*JSONRPCResponse
	if err := json.Unmarshal(responseBody, &responses); err != nil {
		// A batch that fails as a whole (e.g. a parse or invalid-request error)
		// is returned by a compliant server as a single JSON-RPC error object,
		// not an array. Surface that error instead of an opaque unmarshal failure.
		var single JSONRPCResponse
		if jsonErr := json.Unmarshal(responseBody, &single); jsonErr == nil && single.Error != nil {
			return nil, fmt.Errorf("batch request rejected: %w", single.Error)
		}
		return nil, fmt.Errorf("failed to unmarshal batch response: %w", err)
	}

	// JSON-RPC 2.0 permits a server to return batch responses in ANY order; the only
	// reliable way to associate a response with its request is the `id` field. Callers
	// index the returned slice positionally, so realign it to the request order here.
	return reorderBatchResponses(batch.Requests(), responses), nil
}

// reorderBatchResponses realigns batch responses to the request order using the
// JSON-RPC `id`. A request with no matching response gets a nil slot; responses whose
// id matches no request are dropped. This makes positional indexing by the caller safe
// even when the server reorders (or omits) replies.
func reorderBatchResponses(requests []*JSONRPCRequest, responses []*JSONRPCResponse) []*JSONRPCResponse {
	byID := make(map[string]*JSONRPCResponse, len(responses))
	for _, resp := range responses {
		if resp != nil {
			byID[normalizeRPCID(resp.ID)] = resp
		}
	}

	ordered := make([]*JSONRPCResponse, len(requests))
	for i, req := range requests {
		ordered[i] = byID[normalizeRPCID(req.ID)]
	}
	return ordered
}

// normalizeRPCID renders a JSON-RPC id as a stable comparison key. Request ids are
// assigned as int, but after a round trip through JSON the echoed response id decodes
// as float64, so both must canonicalize to the same string.
func normalizeRPCID(id interface{}) string {
	switch v := id.(type) {
	case float64:
		if v == float64(int64(v)) {
			return "n:" + strconv.FormatInt(int64(v), 10)
		}
		return "n:" + strconv.FormatFloat(v, 'g', -1, 64)
	case int:
		return "n:" + strconv.Itoa(v)
	case int64:
		return "n:" + strconv.FormatInt(v, 10)
	case string:
		return "s:" + v
	default:
		return fmt.Sprintf("o:%v", v)
	}
}
