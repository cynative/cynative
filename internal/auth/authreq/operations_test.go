package authreq_test

import (
	"slices"
	"testing"

	"github.com/cynative/cynative/internal/auth/authreq"
)

func TestOperationRecorderIsPerCall(t *testing.T) {
	t.Parallel()
	var parent, child []string
	ctx := authreq.WithOperationRecorder(t.Context(), func(s string) { parent = append(parent, s) })
	inner := authreq.WithOperationRecorder(ctx, func(s string) { child = append(child, s) })
	authreq.RecordOperation(t.Context(), "no recorder")
	authreq.RecordOperation(authreq.WithOperationRecorder(ctx, nil), "disabled")
	authreq.RecordOperation(inner, "child")
	authreq.RecordOperation(ctx, "parent")
	if !slices.Equal(parent, []string{"parent"}) || !slices.Equal(child, []string{"child"}) {
		t.Fatalf("operation recorders crossed calls: parent %q, child %q", parent, child)
	}
}
