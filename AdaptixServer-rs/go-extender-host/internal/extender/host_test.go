package extender

import (
	"adaptix-extender-host/internal/ipc"
	"net/http"
	"testing"
)

func TestEncodingAndDynamicHttpProxy(t *testing.T) {
	if got := ConvertCpToUTF8("hello", 65001); got != "hello" {
		t.Fatalf("unexpected utf8: %q", got)
	}
	if got := Win32Error(5); got != "ACCESS_DENIED" {
		t.Fatalf("unexpected win32 err: %q", got)
	}

	h := NewHost("")
	h.routesMu.Lock()
	h.publicRoutes["GET:/stage.bin"] = routeHandler{
		publicRaw: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Stage", "1")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("PAYLOAD:" + r.URL.Query().Get("k")))
		},
	}
	h.routesMu.Unlock()

	resp, err := h.HandleHttpProxy(&ipc.HttpProxyRequest{
		Meta: ipc.HttpProxyRequestMeta{
			Method: "GET",
			Path:   "/stage.bin",
			Query:  "k=abc",
			Public: true,
		},
	})
	if err != nil {
		t.Fatalf("HandleHttpProxy err: %v", err)
	}
	if resp.Meta.Status != 200 || string(resp.Body) != "PAYLOAD:abc" {
		t.Fatalf("unexpected proxy resp: %+v %q", resp.Meta, string(resp.Body))
	}
}
