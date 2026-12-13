package mitm

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Infisical/agent-vault/internal/brokercore"
)

// Regresses empty POSTs becoming chunked after MaxBytesReader wraps NoBody.
// Proxmox and other fixed-length-only upstreams reject those requests.
func TestProxyPreservesRequestBodyFraming(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		name := "HTTP"
		if useTLS {
			name = "HTTPS"
		}
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name          string
				body          string
				unknownLength bool
			}{
				{name: "empty-fixed"},
				{name: "empty-chunked", unknownLength: true},
				{name: "nonempty-fixed", body: "timeout=30"},
				{name: "nonempty-chunked", body: "timeout=30", unknownLength: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					type observed struct {
						Body             string
						Length           int64
						LengthHeader     string
						TransferEncoding []string
						Authorization    string
					}
					handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						body, err := io.ReadAll(r.Body)
						if err != nil {
							http.Error(w, err.Error(), http.StatusBadRequest)
							return
						}
						_ = json.NewEncoder(w).Encode(observed{string(body), r.ContentLength,
							r.Header.Get("Content-Length"), r.TransferEncoding, r.Header.Get("Authorization")})
					})
					upstream := httptest.NewUnstartedServer(handler)
					if useTLS {
						upstream.StartTLS()
					} else {
						upstream.Start()
					}
					defer upstream.Close()
					u, _ := url.Parse(upstream.URL)
					host, _, _ := net.SplitHostPort(u.Host)
					sr := validTokenResolver("test-token", &brokercore.ProxyScope{
						VaultID: "v1", VaultName: "test-vault", VaultRole: "proxy"})
					cp := &fakeCredProvider{byHost: map[string]fakeInjectResult{
						host: {result: &brokercore.InjectResult{Headers: map[string]string{
							"Authorization": "Bearer injected-secret"}}},
					}}
					proxyURL, roots, p := setupProxy(t, sr, cp)
					if useTLS {
						upstreamRoots := x509.NewCertPool()
						upstreamRoots.AddCert(upstream.Certificate())
						p.upstream.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: upstreamRoots}
					}
					var body io.Reader = strings.NewReader(tc.body)
					if tc.unknownLength {
						body = io.NopCloser(body)
					}
					req, err := http.NewRequest(http.MethodPost, upstream.URL+"/status/start", body)
					if err != nil {
						t.Fatal(err)
					}
					if tc.unknownLength {
						req.ContentLength = -1
					}
					client := newTrustingClient(proxyURL, url.UserPassword("test-token", "test-vault"), roots)
					defer client.CloseIdleConnections()
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("status = %d", resp.StatusCode)
					}
					var got observed
					if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
						t.Fatal(err)
					}
					if got.Body != tc.body || got.Length != int64(len(tc.body)) {
						t.Errorf("upstream body = %q, length = %d; want %q, %d", got.Body, got.Length, tc.body, len(tc.body))
					}
					if len(got.TransferEncoding) != 0 {
						t.Errorf("upstream Transfer-Encoding = %v; want none", got.TransferEncoding)
					}
					if tc.body == "" && got.LengthHeader != "0" {
						t.Errorf("upstream Content-Length header = %q; want 0", got.LengthHeader)
					}
					if got.Authorization != "Bearer injected-secret" {
						t.Error("credential injection failed")
					}
				})
			}
		})
	}
}
