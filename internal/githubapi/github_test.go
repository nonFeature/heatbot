package githubapi

import (
	"context"
	"net/http"
	"testing"
)

func TestNewRequestUsesNeutralUserAgent(t *testing.T) {
	client := New()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req, err := client.newRequest(context.Background(), method, "https://example.invalid/", nil)
		if err != nil {
			t.Fatalf("newRequest: %v", err)
		}
		if got := req.UserAgent(); got != "heatmap-backend" {
			t.Errorf("%s User-Agent = %q, want heatmap-backend", method, got)
		}
	}
}

// Прямое соединение — осознанный выбор: транспорт не должен подхватывать
// HTTP_PROXY/HTTPS_PROXY из окружения за спиной у оператора.
func TestNewUsesDirectConnection(t *testing.T) {
	client := New()
	transport, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type %T", client.http.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("transport.Proxy must be nil: client goes direct")
	}
}
