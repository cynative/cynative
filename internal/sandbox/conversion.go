package sandbox

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/grafana/sobek"

	"github.com/cynative/cynative/internal/audit"
)

const (
	maxPendingTools    = 64
	maxConversionNodes = 4096
	maxConversionDepth = 32
	maxSearchNodes     = 65536
	maxSearchBytes     = 10 * 1024 * 1024
	// MaxArgumentBytes caps tool arguments both in the VM and at the MCP worker boundary.
	MaxArgumentBytes = 64 * 1024
	// MaxInnerCalls caps tool calls per run. The VM counts every attempt. The MCP
	// worker boundary counts only the calls it receives.
	MaxInnerCalls  = 256
	objectFallback = "[object Object]"
)

type conversionMode int

const (
	argumentConversion conversionMode = iota
	consoleConversion
	dataConversion
)

var (
	errConversionLimit   = errors.New("sandbox: value exceeds conversion limit")
	errConversionFailed  = errors.New("sandbox: value conversion failed")
	errConversionReentry = errors.New("sandbox: conversion already in progress")
)

// The closure and its sink callbacks are private to the host. Catching inside
// the closure distinguishes our own stop signals from any JS value thrown by
// a getter or trap. Sobek's watchdog interrupt bypasses the JS catch.
const converterJS = `(() => {
	"use strict";
	const bind = Function.prototype.call.bind(Function.prototype.bind);
	const call = fn => bind(Function.prototype.call, fn);
	const enumerable = call(Object.prototype.propertyIsEnumerable);
	const description = call(Object.getOwnPropertyDescriptor(Symbol.prototype, "description").get);
	const isArray = Array.isArray;
	const keys = Object.keys;
	const isView = ArrayBuffer.isView;
	const viewLength = call(Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "length").get);
	const isoString = call(Date.prototype.toISOString);
	const eachSet = call(Set.prototype.forEach);
	const eachMap = call(Map.prototype.forEach);
	const isInteger = Number.isInteger;
	const isFinite = Number.isFinite;
	const primitiveString = String;
	const bigInt = BigInt;
	const Seen = WeakSet;
	const has = call(Seen.prototype.has);
	const add = call(Seen.prototype.add);
	const remove = call(Seen.prototype.delete);
	const limit = {};
	const unsupported = {};

	return (value, console, tool, maxBytes, charge, write, writeText, kind) => {
		const seen = new Seen();
		let bigIntBound, negativeBigIntBound;
		function visit(depth, nodes) {
			if (!charge(depth, nodes)) throw limit;
		}
		function token(text) {
			if (!write(text)) throw limit;
		}
		function text(value, raw) {
			if (!writeText(value, raw)) throw limit;
		}
		function array(value, depth, typed) {
			const length = typed ? viewLength(value) : value.length;
			if (!isInteger(length) || length < 0) throw unsupported;
			if (length > 0) visit(depth + 1, length);
			token("[");
			for (let i = 0; i < length; i++) {
				if (i > 0) token(",");
				visit(depth + 1, 0);
				if (typed || enumerable(value, i)) encode(value[i], depth + 1, false);
				else token("null");
			}
			token("]");
		}
		function collection(value, depth, map) {
			token("[");
			let first = true;
			const each = map ? eachMap : eachSet;
			each(value, (item, key) => {
				// Charge each entry as visited. A getter can mutate the collection
				// during iteration, so the initial size is not a safe bound.
				visit(depth + 1, 1);
				if (!first) token(",");
				first = false;
				if (map) array([key, item], depth + 1, false);
				else encode(item, depth + 1, false);
			});
			token("]");
		}
		function object(value, depth, error) {
			token("{");
			let first = true;
			function field(key) {
				visit(depth, 1);
				if (!enumerable(value, key)) return;
				if (!first) token(",");
				first = false;
				text(key, false);
				token(":");
				visit(depth + 1, 0);
				encode(value[key], depth + 1, false);
			}
			if (error) {
				// Sobek's for-in iterator materializes the lazy Error.stack
				// and runs name/message getters. Object.keys does neither.
				const own = keys(value);
				for (let i = 0; i < own.length; i++) field(own[i]);
			} else {
				for (const key in value) field(key);
			}
			token("}");
		}
		function encode(value, depth, raw) {
			switch (typeof value) {
			case "undefined": token(raw ? "undefined" : "null"); return;
			case "boolean": token(value ? "true" : "false"); return;
			case "string": text(value, raw); return;
			case "symbol": text(description(value) ?? "", raw); return;
			case "number":
				if (!raw && !isFinite(value)) throw unsupported;
				token(primitiveString(value));
				return;
			case "bigint":
				// Comparison by magnitude bounds native decimal formatting,
				// including when JS supplies an arbitrarily large BigInt.
				if (value >= 10000000000000000000n || value <= -10000000000000000000n) {
					if (bigIntBound === undefined) {
						bigIntBound = 10n ** bigInt(maxBytes);
						negativeBigIntBound = -bigIntBound;
					}
					if (value >= bigIntBound || value <= negativeBigIntBound) throw limit;
				}
				token(primitiveString(value));
				return;
			case "function": throw unsupported;
			}
			if (value === null) { token("null"); return; }
			if (has(seen, value)) throw unsupported;
			add(seen, value);
			if (isArray(value)) array(value, depth, false);
			else if (isView(value)) array(value, depth, true);
			else {
				switch (kind(value)) {
				case "Date": text(isoString(value), raw); break;
				case "Set": collection(value, depth, false); break;
				case "Map": collection(value, depth, true); break;
				case "Error": object(value, depth, true); break;
				default: object(value, depth, false);
				}
			}
			remove(seen, value);
		}

		try {
			visit(0, 1);
			if (tool && (value === undefined || value === null)) token("{}");
			else encode(value, 0, console);
			return 0;
		} catch (e) {
			if (e === limit) return 1;
			if (e === unsupported) return 2;
			return 3;
		}
	};
})()`

const (
	conversionOK = iota
	conversionLimit
	conversionUnsupported
)

func (s *Sandbox) installConverter() error {
	value, err := s.vm.RunString(converterJS)
	if err != nil {
		return fmt.Errorf("sandbox: install converter: %w", err)
	}

	// The static source evaluates to the converter function.
	s.converter, _ = sobek.AssertFunction(value)

	return nil
}

// conversionKind examines Sobek's native type without exporting the graph or
// consulting user-controlled prototypes, symbols, iterators or coercion hooks.
// Arrays have already been handled before this callback.
func conversionKind(obj *sobek.Object) string {
	switch obj.ExportType() {
	case reflect.TypeFor[[][2]any]():
		return "Map"
	case reflect.TypeFor[[]any]():
		return "Set"
	}

	return obj.ClassName()
}

func (s *Sandbox) convert(value sobek.Value, mode conversionMode, maxBytes int) (string, error) {
	s.converting = true
	defer func() { s.converting = false }()

	sink := conversionSink{maxBytes: maxBytes, maxNodes: maxConversionNodes}
	if mode == dataConversion {
		sink.maxNodes = maxSearchNodes
	}
	writeText := func(call sobek.FunctionCall) sobek.Value {
		// The private JS closure supplies a string primitive and a boolean.
		text, _ := call.Argument(0).(sobek.String)

		return s.vm.ToValue(sink.writeString(text, call.Argument(1).ToBoolean()))
	}
	status, err := s.converter(
		sobek.Undefined(), value, s.vm.ToValue(mode == consoleConversion),
		s.vm.ToValue(mode == argumentConversion), s.vm.ToValue(min(maxBytes, MaxArgumentBytes)),
		s.vm.ToValue(sink.charge), s.vm.ToValue(sink.write), s.vm.ToValue(writeText), s.vm.ToValue(conversionKind),
	)
	if err != nil {
		return "", err
	}

	switch status.ToInteger() {
	case conversionOK:
		return sink.out.String(), nil
	case conversionLimit:
		return sink.out.String(), errConversionLimit
	case conversionUnsupported:
		if mode == dataConversion {
			return "", errConversionFailed
		}
		sink.out.Reset()

		fallback := objectFallback
		if mode == argumentConversion {
			// The tool gets an empty object in place of what the script passed.
			audit.MarkHint(s.runCtx, audit.HintConversion)
			fallback = emptyObject
		}

		if !sink.write(fallback) {
			return "", errConversionLimit
		}

		return sink.out.String(), nil
	default:
		return "", errConversionFailed
	}
}

type conversionSink struct {
	out      strings.Builder
	nodes    int
	maxNodes int
	maxBytes int
}

func (s *conversionSink) charge(depth int, nodes float64) bool {
	if depth > maxConversionDepth || nodes > float64(s.maxNodes-s.nodes) || s.out.Len() == s.maxBytes {
		return false
	}

	s.nodes += int(nodes)

	return true
}

// write takes only host-owned tokens or the bounded decimal form of a primitive.
func (s *conversionSink) write(text string) bool {
	if len(text) > s.maxBytes-s.out.Len() {
		return false
	}

	s.out.WriteString(text)

	return true
}

// writeString probes each rune's encoded width before appending it. Reading
// incrementally also avoids Sobek's Length method, which can transcode an
// entire lazy string imported from Go before returning its length.
func (s *conversionSink) writeString(value sobek.String, raw bool) bool {
	if !raw {
		const jsonQuoteBytes = 2
		if s.maxBytes-s.out.Len() < jsonQuoteBytes {
			return false
		}

		s.out.WriteByte('"')
	}

	return s.writeRunes(value.Reader(), raw)
}

func (s *conversionSink) writeRunes(reader io.RuneReader, raw bool) bool {
	for {
		r, size, err := reader.ReadRune()
		// Sobek reports a consumed unpaired surrogate with InvalidRuneError.
		// Preserve the replacement character and any subsequent text. Never
		// retry an error without progress or an unknown error.
		if err != nil && (size == 0 || !errors.Is(err, sobek.InvalidRuneError)) {
			return errors.Is(err, io.EOF) && (raw || s.write(`"`))
		}

		// Converting an unpaired surrogate to a Go string yields RuneError.
		text := string(r)
		if !raw {
			text = escapeJSONRune(r)
		}
		if !s.write(text) {
			return false
		}
	}
}

// escapeJSONRune keeps Go's JSON encodings for quotes, controls and HTML
// specials. Converting an unpaired UTF-16 surrogate to a Go string repairs it.
func escapeJSONRune(r rune) string {
	switch r {
	case '"':
		return `\"`
	case '\\':
		return `\\`
	case '\b':
		return `\b`
	case '\f':
		return `\f`
	case '\n':
		return `\n`
	case '\r':
		return `\r`
	case '\t':
		return `\t`
	}

	if r < ' ' || r == '<' || r == '>' || r == '&' || r == '\u2028' || r == '\u2029' {
		return fmt.Sprintf(`\u%04x`, r)
	}

	return string(r)
}

// truncateUTF8 expects a valid string and returns the longest complete prefix.
func truncateUTF8(text string, limit int) string {
	if len(text) <= limit {
		return text
	}

	for !utf8.RuneStart(text[limit]) {
		limit--
	}

	return text[:limit]
}
