package doctor

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gentleman-programming/gentle-ai/v2/internal/runtimecertification"
)

func TestRuntimeCertificationCheckSummarizesSuppliedRecord(t *testing.T) {
	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	tuple := runtimecertification.OpenCodeDebugAgentTuple("1.18.5", "sha256:binary", "darwin", "arm64", "gentle-orchestrator", []string{"sha256:agent"})
	record := runtimecertification.Record{SchemaVersion: runtimecertification.SchemaV1, EvidenceKind: runtimecertification.EvidenceOracle, Tuple: tuple, Limitations: []string{"loaded evidence only"}, ExpiresAt: now.Add(time.Hour), OracleResult: runtimecertification.OracleResult{Status: runtimecertification.OracleStatusPass, Payload: []byte(`{"name":"gentle-orchestrator"}`)}}

	for _, tt := range []struct {
		name   string
		policy runtimecertification.Policy
		want   Status
	}{
		{name: "pass", policy: runtimecertification.Policy{Expected: tuple, Now: now}, want: StatusPass},
		{name: "revoked", policy: runtimecertification.Policy{Expected: tuple, Now: now, Revocations: []runtimecertification.Revocation{{ClientVersion: "1.18.5"}}}, want: StatusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result := RuntimeCertificationCheck(record, tt.policy).Run(context.Background())
			if result.Status != tt.want {
				t.Fatalf("status = %s, want %s; detail: %s", result.Status, tt.want, result.Detail)
			}
			for _, want := range []string{"client range 1.18.5", "evidence boundaries 1", "limitations: loaded evidence only"} {
				if !strings.Contains(result.Detail, want) {
					t.Fatalf("detail %q does not contain %q", result.Detail, want)
				}
			}
		})
	}
}
