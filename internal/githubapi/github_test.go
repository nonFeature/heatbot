package githubapi

import (
	"net/http"
	"testing"
)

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
