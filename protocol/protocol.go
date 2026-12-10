// SPDX-License-Identifier: MIT

// Package protocol implements the QuollCall v1 wire format.
package protocol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/bits"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	TelemetryPath = "/v1/telemetry"
	FeedbackPath  = "/v1/feedback"
	TelemetryMax  = 16 << 10
	FeedbackMax   = 32 << 10
	MaxAge        = 15 * time.Minute
	MaxFuture     = 5 * time.Minute
	DedupAge      = 24 * time.Hour
	DefaultProof  = 22
	MaxProof      = 26
	MaxCount      = 1<<53 - 1
	MaxNumber     = 1e12
)

var (
	Slug           = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?$`)
	Label          = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	Name           = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	Version        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
	Platform       = regexp.MustCompile(`^[a-z0-9]{1,15}/[a-z0-9]{1,15}$`)
	ID             = regexp.MustCompile(`^[a-f0-9]{32}$`)
	ErrInvalid     = errors.New("invalid QuollCall JSON")
	ErrProofBudget = errors.New("QuollCall proof budget exhausted")
)

type Envelope struct {
	Product      string          `json:"product"`
	Version      string          `json:"version"`
	Timestamp    string          `json:"timestamp"`
	PublicKey    string          `json:"public_key"`
	Proof        string          `json:"proof"`
	SubmissionID string          `json:"submission_id"`
	Data         json.RawMessage `json:"data"`
}

type Telemetry struct {
	ConsentLevel   int               `json:"consent_level"`
	ConsentVersion int               `json:"consent_version"`
	SessionID      string            `json:"session_id"`
	Environment    string            `json:"environment,omitempty"`
	Platform       string            `json:"platform,omitempty"`
	Deployment     string            `json:"deployment,omitempty"`
	UptimeSeconds  *uint64           `json:"uptime_seconds,omitempty"`
	Metrics        map[string]any    `json:"metrics,omitempty"`
	Errors         map[string]uint64 `json:"errors,omitempty"`
}

type Feedback struct {
	Type       string            `json:"type,omitempty"`
	Subject    string            `json:"subject,omitempty"`
	Message    string            `json:"message"`
	ReplyEmail string            `json:"reply_email,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

type Failure struct {
	Code               string `json:"code"`
	RequiredDifficulty *int   `json:"required_difficulty,omitempty"`
}

func decode64(encoded string, size int) ([]byte, bool) {
	if len(encoded) != base64.StdEncoding.EncodedLen(size) {
		return nil, false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return raw, err == nil && len(raw) == size && base64.StdEncoding.EncodeToString(raw) == encoded
}

func signingInput(path string, body []byte) []byte {
	return append([]byte("quollcall/v1\nPOST\n"+path+"\n"), body...)
}

func Sign(private ed25519.PrivateKey, path string, body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(private, signingInput(path, body)))
}

func Verify(public ed25519.PublicKey, path string, body []byte, signature string) bool {
	sig, ok := decode64(signature, ed25519.SignatureSize)
	return ok && len(public) == ed25519.PublicKeySize && ed25519.Verify(public, signingInput(path, body), sig)
}

func Fingerprint(public ed25519.PublicKey) string {
	hash := sha256.Sum256(public)
	return hex.EncodeToString(hash[:])
}

func RandomID() string {
	var raw [16]byte
	// The signature carries no error and callers cannot mint a weaker ID
	// instead, so a broken entropy source is fatal rather than silent.
	if _, err := rand.Read(raw[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(raw[:])
}

func proofInput(product string, public ed25519.PublicKey) []byte {
	input := append([]byte("quollcall/v1/pow\x00"), byte(len(product)))
	input = append(input, product...)
	input = append(input, public...)
	return append(input, make([]byte, 8)...)
}

func proofBits(hash [32]byte) int {
	n := 0
	for _, b := range hash {
		n += bits.LeadingZeros8(b)
		if b != 0 {
			break
		}
	}
	return n
}

func ProofBits(product string, public ed25519.PublicKey, nonce uint64) int {
	input := proofInput(product, public)
	binary.BigEndian.PutUint64(input[len(input)-8:], nonce)
	return proofBits(sha256.Sum256(input))
}

// Grind searches at most budget nonces on the calling goroutine.
func Grind(ctx context.Context, product string, public ed25519.PublicKey, difficulty int, start, budget uint64) (uint64, error) {
	if difficulty < 0 || difficulty > MaxProof || !Slug.MatchString(product) || len(public) != ed25519.PublicKeySize {
		return 0, ErrInvalid
	}
	input := proofInput(product, public)
	tail := input[len(input)-8:]
	for i := uint64(0); i < budget; i++ {
		if i%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
		}
		binary.BigEndian.PutUint64(tail, start+i)
		if proofBits(sha256.Sum256(input)) >= difficulty {
			return start + i, nil
		}
	}
	return 0, ErrProofBudget
}

// Object validates the entire JSON tree before returning exact-case top-level fields.
func Object(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) || !validUnicodeEscapes(raw) || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := value(d, 0); err != nil {
		return nil, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, ErrInvalid
	}
	return obj, nil
}

func value(d *json.Decoder, depth int) error {
	if depth > 8 {
		return ErrInvalid
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return ErrInvalid
			}
			seen[name] = true
			if err := value(d, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := value(d, depth+1); err != nil {
				return err
			}
		}
	default:
		if n, ok := tok.(json.Number); ok {
			_, err = strconv.ParseFloat(string(n), 64)
		}
		return err
	}
	_, err = d.Token()
	return err
}

// encoding/json replaces unpaired UTF-16 surrogates. Reject them to keep decoded
// strings unambiguous across implementations.
func validUnicodeEscapes(raw []byte) bool {
	for i := 0; i+1 < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' || i+4 >= len(raw) {
			continue
		}
		first, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if first >= 0xdc00 && first <= 0xdfff {
			return false
		}
		if first >= 0xd800 && first <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			second, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || second < 0xdc00 || second > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

func Fields(obj map[string]json.RawMessage, required, optional map[string]any) error {
	for key, target := range required {
		raw, ok := obj[key]
		if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, target) != nil {
			return ErrInvalid
		}
	}
	for key, target := range optional {
		if raw, ok := obj[key]; ok && (bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, target) != nil) {
			return ErrInvalid
		}
	}
	return nil
}

func Parse(body []byte) (Envelope, ed25519.PublicKey, time.Time, uint64, error) {
	var e Envelope
	obj, err := Object(body)
	if err != nil || Fields(obj, map[string]any{
		"product": &e.Product, "version": &e.Version, "timestamp": &e.Timestamp,
		"public_key": &e.PublicKey, "proof": &e.Proof, "submission_id": &e.SubmissionID, "data": &e.Data,
	}, nil) != nil || !Slug.MatchString(e.Product) || !Version.MatchString(e.Version) || !ID.MatchString(e.SubmissionID) || e.Data[0] != '{' {
		return e, nil, time.Time{}, 0, ErrInvalid
	}
	key, ok := decode64(e.PublicKey, ed25519.PublicKeySize)
	ts, timeErr := time.Parse(time.RFC3339Nano, e.Timestamp)
	nonce, nonceErr := strconv.ParseUint(e.Proof, 10, 64)
	if !ok || timeErr != nil || !ts.Equal(ts.UTC()) || ts.UTC().Format(time.RFC3339Nano) != e.Timestamp || nonceErr != nil || strconv.FormatUint(nonce, 10) != e.Proof {
		return e, nil, time.Time{}, 0, ErrInvalid
	}
	return e, key, ts, nonce, nil
}
