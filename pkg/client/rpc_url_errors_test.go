package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// assertURLError checks that err still wraps a *url.Error, which is also a
// net.Error, naming only the scheme and host of the RPC URL.
func assertURLError(t *testing.T, err error, schemeAndHost string) {
	t.Helper()
	var urlErr *url.Error
	require.True(t, errors.As(err, &urlErr), "the *url.Error is kept")
	assert.Equal(t, schemeAndHost, urlErr.URL)
	var netErr net.Error
	assert.True(t, errors.As(err, &netErr), "the error still matches net.Error")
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
	assert.Contains(t, err.Error(), "failed to send eth_signTransaction request: failed to send HTTP request: Post \""+server.URL+"\": ")
	assertURLError(t, err, server.URL)

	_, err = client.SendRawTransaction(ctx, "0x76")
	assertNoRPCURL(t, err, rpcURL)
	assertURLError(t, err, server.URL)

	_, err = client.SendRequest(ctx, "eth_blockNumber")
	assertNoRPCURL(t, err, rpcURL)
	assertURLError(t, err, server.URL)

	_, err = client.SendBatch(ctx, NewBatchRequest().Add("eth_blockNumber"))
	assertNoRPCURL(t, err, rpcURL)
	assertURLError(t, err, server.URL)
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
	assertURLError(t, err, server.URL)

	_, err = New(rpcURL, WithTimeout(10*time.Millisecond)).SendRequest(context.Background(), "eth_blockNumber")
	assertNoRPCURL(t, err, rpcURL)
	var netErr net.Error
	require.True(t, errors.As(err, &netErr), "the error still matches net.Error")
	assert.True(t, netErr.Timeout())
}

func TestCanceledRequestStillMatchesNetError(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer server.Close()
	defer close(release)
	rpcURL := server.URL + rpcURLKeys

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	_, err := New(rpcURL).SendRequest(ctx, "eth_blockNumber")
	assertNoRPCURL(t, err, rpcURL)
	assert.ErrorIs(t, err, context.Canceled)
	// context.Canceled is not a net.Error itself, so this match comes from the *url.Error.
	assertURLError(t, err, server.URL)
}

func TestInvalidRPCURLErrorLeavesOutTheRPCURL(t *testing.T) {
	rpcURL := "http://rpc.example:port" + rpcURLKeys
	_, err := New(rpcURL).SendRequest(context.Background(), "eth_blockNumber")
	assertNoRPCURL(t, err, rpcURL)
	assert.Contains(t, err.Error(), "failed to create HTTP request: parse \"\": ")
	var urlErr *url.Error
	require.True(t, errors.As(err, &urlErr))
	assert.Empty(t, urlErr.URL)
}
