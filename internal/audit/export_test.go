package audit

import "time"

type redactor interface {
	Redact(string) string
}

// WithClock injects a deterministic clock (test seam); nil is ignored.
func WithClock(c func() time.Time) Option {
	return func(l *Logger) {
		if c != nil {
			l.clock = c
		}
	}
}

// WithRedactor injects a redactor (test seam); nil is ignored.
func WithRedactor(r redactor) Option {
	return func(l *Logger) {
		if r != nil {
			l.redactText = r.Redact
		}
	}
}

// WithMarshal injects a marshaler before the logger is used by concurrent callers.
func WithMarshal(l *Logger, marshal func(any) ([]byte, error)) {
	l.marshal = marshal
}
