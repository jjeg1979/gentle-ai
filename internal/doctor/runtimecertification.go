package doctor

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gentleman-programming/gentle-ai/v2/internal/runtimecertification"
)

const CheckRuntimeCertification CheckID = "runtime-certification"

func RuntimeCertificationCheck(record runtimecertification.Record, policy runtimecertification.Policy) Check {
	return Check{ID: CheckRuntimeCertification, Run: func(context.Context) Result {
		if policy.Now.IsZero() {
			policy.Now = time.Now()
		}
		evaluation := runtimecertification.Evaluate(record, policy)
		return Result{
			Status: doctorStatusForRuntimeCertification(evaluation.State),
			Detail: runtimeCertificationDetail(record, evaluation),
		}
	}}
}

func runtimeCertificationDetail(record runtimecertification.Record, evaluation runtimecertification.Evaluation) string {
	parts := []string{fmt.Sprintf("runtime certification %s: %s", evaluation.State, evaluation.Detail)}
	if record.ClientVersionRange != "" {
		parts = append(parts, "client range "+record.ClientVersionRange)
	}
	if len(record.EvidenceBoundaryDigests) > 0 {
		parts = append(parts, fmt.Sprintf("evidence boundaries %d", len(record.EvidenceBoundaryDigests)))
	}
	if len(record.Limitations) > 0 {
		parts = append(parts, "limitations: "+strings.Join(record.Limitations, "; "))
	}
	return strings.Join(parts, "; ")
}

func doctorStatusForRuntimeCertification(state runtimecertification.State) Status {
	switch state {
	case runtimecertification.StateCertifiedCurrent:
		return StatusPass
	case runtimecertification.StateFailed, runtimecertification.StateRevoked:
		return StatusFail
	default:
		return StatusWarn
	}
}
