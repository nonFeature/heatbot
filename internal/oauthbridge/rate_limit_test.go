package oauthbridge

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWorkerRateLimitMapsToSentinelAcrossOperations(t *testing.T) {
	for _, operation := range []string{"start", "result", "ack", "cancel"} {
		t.Run(operation, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"status":"error","error":"ratelimit"}`))
			}))
			defer server.Close()

			client := New(server.URL, "bridge-secret")
			var err error
			switch operation {
			case "start":
				_, err = client.Start(context.Background(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "github")
			case "result":
				_, err = client.Result(context.Background(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
			case "ack":
				err = client.Acknowledge(context.Background(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", testFlowID)
			case "cancel":
				err = client.Cancel(context.Background(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "github")
			}
			if !errors.Is(err, ErrRateLimited) {
				t.Fatalf("%s error = %v, want ErrRateLimited", operation, err)
			}
		})
	}
}
