package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An RPC URL may hold an API key in its path or query.
const rpcURLKeys = "/path-key?apikey=query-key"

func assertNoRPCURL(t *testing.T, err error, rpcURL string) {
	t.Helper()
	require.Error(t, err)
	assert.NotContains(t, err.Error(), rpcURL)
	assert.NotContains(t, err.Error(), "path-key")
	assert.NotContains(t, err.Error(), "query-key")
}

func TestRequestErrorsLeaveOutTheRPCURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	rpcURL := server.URL + rpcURLKeys
	// Nothing listens once the server is closed, so every request fails to connect.
	server.Close()
	client := New(rpcURL)
	ctx := context.Background()

	_, err := client.SignTransaction(ctx, map[string]string{})
	assertNoRPCURL(t, err, rpcURL)
	assert.Contains(t, err.Error(), "failed to send eth_signTransaction request: failed to send HTTP request: Post: ")

	_, err = client.SendRawTransaction(ctx, "0x76")
	assertNoRPCURL(t, err, rpcURL)
	var netErr net.Error
	assert.True(t, errors.As(err, &netErr), "the underlying net.Error is kept")

	_, err = client.SendRequest(ctx, "eth_blockNumber")
	assertNoRPCURL(t, err, rpcURL)

	_, err = client.SendBatch(ctx, NewBatchRequest().Add("eth_blockNumber"))
	assertNoRPCURL(t, err, rpcURL)
}

func TestRequestTimeoutsLeaveOutTheRPCURL(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer server.Close()
	defer close(release)
	rpcURL := server.URL + rpcURLKeys

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err := New(rpcURL).SendRawTransaction(ctx, "0x76")
	assertNoRPCURL(t, err, rpcURL)
	assert.ErrorIs(t, err, context.DeadlineExceeded)

	_, err = New(rpcURL, WithTimeout(10*time.Millisecond)).SendRequest(context.Background(), "eth_blockNumber")
	assertNoRPCURL(t, err, rpcURL)
	var netErr net.Error
	require.True(t, errors.As(err, &netErr), "the underlying net.Error is kept")
	assert.True(t, netErr.Timeout())
}

func TestInvalidRPCURLErrorLeavesOutTheRPCURL(t *testing.T) {
	rpcURL := "http://rpc.example:port" + rpcURLKeys
	_, err := New(rpcURL).SendRequest(context.Background(), "eth_blockNumber")
	assertNoRPCURL(t, err, rpcURL)
	assert.Contains(t, err.Error(), "failed to create HTTP request: parse: ")
}
