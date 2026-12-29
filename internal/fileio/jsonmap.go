package fileio

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

const (
	defaultReadRetries = 3
	defaultReadBackoff = 100 * time.Millisecond
)

// JSONObject represents a JSON object whose values are kept as raw JSON bytes.
// Surgical updates modify targeted keys while preserving unknown user fields byte-for-byte.
type JSONObject map[string]json.RawMessage

// ReadJSONObject reads a JSON object file from disk.
// Missing files return an empty JSONObject with exists=false and nil error.
// Empty/whitespace or top-level null files return an empty JSONObject with exists=true.
func ReadJSONObject(path string) (JSONObject, bool, error) {
	raw, err := os.ReadFile(ExpandHome(path))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return JSONObject{}, false, nil
		}
		return nil, false, fmt.Errorf("fileio: read %q: %w", path, err)
	}
	obj, err := ParseJSONObject(raw)
	if err != nil {
		return nil, true, fmt.Errorf("fileio: parse %q: %w", path, err)
	}
	return obj, true, nil
}

// ReadJSONObjectWithRetry reads a JSON object file, retrying transient read/parse errors
// caused by concurrent writers (such as Claude Code updating ~/.claude.json).
func ReadJSONObjectWithRetry(path string, attempts int, backoff time.Duration) (JSONObject, bool, error) {
	if attempts <= 0 {
		attempts = defaultReadRetries
	}
	if backoff <= 0 {
		backoff = defaultReadBackoff
	}

	var (
		obj    JSONObject
		exists bool
		err    error
	)
	for attempt := range attempts {
		obj, exists, err = ReadJSONObject(path)
		if err == nil {
			return obj, exists, nil
		}
		if attempt < attempts-1 {
			time.Sleep(backoff)
		}
	}
	return nil, exists, err
}

// ParseJSONObject parses raw JSON bytes into a JSONObject.
func ParseJSONObject(data []byte) (JSONObject, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return JSONObject{}, nil
	}
	obj := JSONObject{}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return JSONObject{}, nil
	}
	return obj, nil
}

// Has reports whether key is present in the object.
func (o JSONObject) Has(key string) bool {
	if o == nil {
		return false
	}
	_, ok := o[key]
	return ok
}

// Raw returns a copy of the raw JSON bytes stored under key.
func (o JSONObject) Raw(key string) (json.RawMessage, bool) {
	if o == nil {
		return nil, false
	}
	raw, ok := o[key]
	if !ok {
		return nil, false
	}
	return bytes.Clone(raw), true
}

// SetRaw stores pre-encoded JSON bytes under key after validating syntax.
func (o JSONObject) SetRaw(key string, raw json.RawMessage) error {
	if !json.Valid(raw) {
		return fmt.Errorf("fileio: invalid json for key %q", key)
	}
	o[key] = bytes.Clone(raw)
	return nil
}

// Set marshals v and stores the resulting JSON bytes under key.
func (o JSONObject) Set(key string, v any) error {
	encoded, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("fileio: marshal key %q: %w", key, err)
	}
	o[key] = json.RawMessage(encoded)
	return nil
}

// Delete removes key from the object.
func (o JSONObject) Delete(key string) {
	delete(o, key)
}

// String decodes a JSON string value at key.
func (o JSONObject) String(key string) (string, bool) {
	raw, ok := o.Raw(key)
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// ScalarString decodes a JSON string, number, or boolean at key into its string form.
// This preserves compatibility when user-edited env maps contain numeric/bool scalars.
func (o JSONObject) ScalarString(key string) (string, bool) {
	raw, ok := o.Raw(key)
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, true
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return strconv.FormatBool(b), true
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&n); err == nil && n.String() != "" {
		return n.String(), true
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", true
	}
	return string(trimmed), true
}

// Bool decodes a JSON boolean value at key.
func (o JSONObject) Bool(key string) (bool, bool) {
	raw, ok := o.Raw(key)
	if !ok {
		return false, false
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, false
	}
	return b, true
}

// Object decodes a nested JSON object at key into a JSONObject.
// Returns (empty, false, nil) if absent or not a JSON object; returns an error on malformed JSON.
func (o JSONObject) Object(key string) (JSONObject, bool, error) {
	raw, ok := o.Raw(key)
	if !ok {
		return JSONObject{}, false, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return JSONObject{}, false, nil
	}
	child, err := ParseJSONObject(trimmed)
	if err != nil {
		return nil, false, fmt.Errorf("fileio: parse nested object %q: %w", key, err)
	}
	return child, true, nil
}

// SetObject stores child as a nested JSON object under key.
func (o JSONObject) SetObject(key string, child JSONObject) error {
	if child == nil {
		child = JSONObject{}
	}
	return o.Set(key, child)
}

// UnmarshalField decodes key into a typed Go value T.
// Returns (zero, false, nil) when key is absent.
func UnmarshalField[T any](obj JSONObject, key string) (T, bool, error) {
	var zero T
	raw, ok := obj.Raw(key)
	if !ok {
		return zero, false, nil
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return zero, true, fmt.Errorf("fileio: unmarshal field %q: %w", key, err)
	}
	return out, true, nil
}
