package authreq

import "context"

type operationKey struct{}

// WithOperationRecorder gives the action gates a per-call observer. A nil
// observer isolates a call that should not report to its parent.
func WithOperationRecorder(ctx context.Context, record func(string)) context.Context {
	return context.WithValue(ctx, operationKey{}, record)
}

// RecordOperation reports a catalog match or a fixed classification before
// the policy decision. Never pass a request value or an error message here.
func RecordOperation(ctx context.Context, name string) {
	if record, _ := ctx.Value(operationKey{}).(func(string)); record != nil {
		record(name)
	}
}
