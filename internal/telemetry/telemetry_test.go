package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestOTLPIsOptIn(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		env     map[string]string
		pushing bool
		wantErr bool
	}{
		{"nothing set", nil, false, false},
		{"endpoint set", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318"}, true, false},
		{"metrics endpoint, grpc", map[string]string{"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": "http://collector:4317", "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"}, true, false},
		{"exporter none wins", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318", "OTEL_METRICS_EXPORTER": "none"}, false, false},
		{"unknown protocol", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318", "OTEL_EXPORTER_OTLP_PROTOCOL": "carrier-pigeon"}, false, true},
		{"unknown exporter", map[string]string{"OTEL_METRICS_EXPORTER": "console"}, false, true},
	}
	for _, tc := range cases {
		p, err := New(ctx, Config{ServiceName: "test", Getenv: env(tc.env)})
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if err == nil {
			if p.Pushing != tc.pushing {
				t.Errorf("%s: pushing = %v, want %v", tc.name, p.Pushing, tc.pushing)
			}
			sctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
			_ = p.Shutdown(sctx) // nothing listens at the endpoint
			cancel()
		}
	}
}

func TestBoundedEvent(t *testing.T) {
	for in, want := range map[string]string{"workflow_run": "workflow_run", "ping": "ping", "": "none", "push": "other", "x\ny": "other"} {
		if got := boundedEvent(in); got != want {
			t.Errorf("boundedEvent(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOTLPPush(t *testing.T) {
	got := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Method + " " + r.URL.Path
	}))
	defer srv.Close()
	// The OTLP exporter reads the standard variables itself.
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", srv.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "true")
	ctx := context.Background()
	p, err := New(ctx, Config{ServiceName: "test"})
	if err != nil || !p.Pushing {
		t.Fatalf("New: %v, pushing=%v", err, p != nil && p.Pushing)
	}
	c, _ := p.mp.Meter("test").Int64Counter("pushed")
	c.Add(ctx, 1)
	if err := p.ForceFlush(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case req := <-got:
		if req != "POST /v1/metrics" {
			t.Errorf("collector got %q", req)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was pushed")
	}
	_ = p.Shutdown(ctx)
}
