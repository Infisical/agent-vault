package isolation

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
	"time"
)

func TestNewSessionID_Format(t *testing.T) {
	sid, err := NewSessionID()
	if err != nil {
		t.Fatalf("NewSessionID: %v", err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(sid) {
		t.Errorf("sid = %q, want 16 lowercase hex chars", sid)
	}
	// Two calls must produce distinct IDs; probabilistic but safe in
	// practice with 8 bytes of randomness.
	other, _ := NewSessionID()
	if sid == other {
		t.Error("two NewSessionID calls returned the same value")
	}
}

func TestNetworkName_Format(t *testing.T) {
	if got := networkName("abcd1234ef567890"); got != "agent-vault-abcd1234ef567890" {
		t.Errorf("networkName = %q", got)
	}
	if want := NetworkNamePrefix + "X"; want != "agent-vault-X" {
		t.Errorf("prefix const drifted: %q", NetworkNamePrefix)
	}
}

func TestShouldPrune_GracePeriodProtectsRecentNetworks(t *testing.T) {
	now := time.Now()
	cutoff := now.Add(-60 * time.Second)
	tests := []struct {
		name       string
		info       networkInfo
		wantPrune  bool
		wantReason string
	}{
		{
			name:       "empty + old: prune",
			info:       networkInfo{Created: now.Add(-120 * time.Second)},
			wantPrune:  true,
			wantReason: "stale",
		},
		{
			name:       "empty + young (in grace): keep",
			info:       networkInfo{Created: now.Add(-10 * time.Second)},
			wantPrune:  false,
			wantReason: "grace-period (racing invocation may be attaching)",
		},
		{
			name:       "has containers + old: keep",
			info:       networkInfo{Created: now.Add(-120 * time.Second), Containers: map[string]any{"c1": nil}},
			wantPrune:  false,
			wantReason: "in use",
		},
		{
			name:       "has containers + young: keep",
			info:       networkInfo{Created: now.Add(-10 * time.Second), Containers: map[string]any{"c1": nil}},
			wantPrune:  false,
			wantReason: "in use",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldPrune(tc.info, cutoff)
			if got != tc.wantPrune {
				t.Errorf("shouldPrune(%+v, cutoff=%v) = %v, want %v (%s)",
					tc.info, cutoff, got, tc.wantPrune, tc.wantReason)
			}
		})
	}
}

func TestParseNetworkInspect(t *testing.T) {
	data := []byte(`{"Created":"2026-04-20T12:34:56Z","Containers":{"abc123":{}}}`)
	got, err := parseNetworkInspect(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(got.Containers) != 1 {
		t.Errorf("Containers len = %d, want 1", len(got.Containers))
	}
	if got.Created.IsZero() {
		t.Error("Created is zero")
	}
}

func TestParseNetworkInspect_EmptyContainers(t *testing.T) {
	data := []byte(`{"Created":"2026-04-20T12:34:56Z","Containers":{}}`)
	got, err := parseNetworkInspect(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(got.Containers) != 0 {
		t.Errorf("expected empty Containers")
	}
}

func TestHostBindIP(t *testing.T) {
	// macOS/Windows: 0.0.0.0 so Docker Desktop can deliver
	// host.docker.internal traffic regardless of which host interface
	// its VM backend routes through.
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		n := &Network{GatewayIP: net.ParseIP("172.20.0.1")}
		got := HostBindIP(n)
		if !got.Equal(net.IPv4(0, 0, 0, 0)) {
			t.Errorf("HostBindIP on %s = %v, want 0.0.0.0", runtime.GOOS, got)
		}
	}
	// Linux path (or whatever host we're on): gateway IP passthrough.
	if runtime.GOOS == "linux" {
		want := net.ParseIP("172.20.0.1")
		got := HostBindIP(&Network{GatewayIP: want})
		if !got.Equal(want) {
			t.Errorf("HostBindIP on linux = %v, want %v", got, want)
		}
		if HostBindIP(nil) != nil {
			t.Error("HostBindIP(nil) should return nil on linux")
		}
	}
}

func TestParseNetworkGateway(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"docker IPAM", `{"IPAM":{"Config":[{"Subnet":"172.20.0.0/16","Gateway":"172.20.0.1"}]}}`, "172.20.0.1"},
		{"podman subnets", `{"subnets":[{"subnet":"10.89.0.0/24","gateway":"10.89.0.1"}]}`, "10.89.0.1"},
		{"podman array", `[{"subnets":[{"gateway":"10.89.0.1"}]}]`, "10.89.0.1"},
		{"skips empty and invalid", `{"IPAM":{"Config":[{"Gateway":""},{"Gateway":"nope"},{"Gateway":"fd00::1"}]}}`, "fd00::1"},
		{"docker wins when both present", `{"IPAM":{"Config":[{"Gateway":"172.20.0.1"}]},"subnets":[{"gateway":"10.89.0.1"}]}`, "172.20.0.1"},
		{"no gateway", `{"IPAM":{"Config":null},"subnets":[{"subnet":"10.89.0.0/24"}]}`, ""},
		{"empty array", `[]`, ""},
		{"invalid json", `not json`, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseNetworkGateway([]byte(tc.in))
			if tc.want == "" {
				if err == nil {
					t.Fatalf("got %v, want error", got)
				}
				return
			}
			if err != nil || !got.Equal(net.ParseIP(tc.want)) {
				t.Fatalf("got %v, %v; want %s", got, err, tc.want)
			}
		})
	}
}

// Podman emits lowercase keys. encoding/json matches keys
// case-insensitively, so parseNetworkInspect already reads them; this pins
// that so prune does not treat every Podman network as brand new or stale.
func TestParseNetworkInspect_PodmanLowercaseKeys(t *testing.T) {
	got, err := parseNetworkInspect([]byte(`{"created":"2026-04-20T12:34:56Z","containers":{"abc123":{}}}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.Created.IsZero() || len(got.Containers) != 1 {
		t.Errorf("lowercase keys not read: %+v", got)
	}
}

// A fake `docker` that behaves like Podman: the IPAM template fails with
// exit 125 and `{{json .}}` returns Podman's JSON.
func TestInspectNetworkGateway_PodmanShim(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell shim")
	}
	dir := t.TempDir()
	shim := "#!/bin/sh\ncase \"$*\" in *IPAM*) echo \"can't evaluate field IPAM\" >&2; exit 125;; esac\n" +
		"echo '{\"name\":\"n\",\"subnets\":[{\"subnet\":\"10.89.0.0/24\",\"gateway\":\"10.89.0.1\"}]}'\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(shim), 0o700); err != nil { //nolint:gosec // test shim must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	gw, err := inspectNetworkGateway(context.Background(), "n")
	if err != nil || !gw.Equal(net.ParseIP("10.89.0.1")) {
		t.Fatalf("gateway = %v, %v; want 10.89.0.1", gw, err)
	}
}
