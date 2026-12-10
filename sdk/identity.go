// SPDX-License-Identifier: MIT

package quollcall

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/dellarb/quollcall/protocol"
)

var errIdentity = errors.New("QuollCall identity or local state unavailable")

func atomicFile(dir, name string, raw []byte, initOnly bool) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return errIdentity
	}
	f, err := os.CreateTemp(dir, ".quollcall-*")
	if err != nil {
		return errIdentity
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(raw)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return errIdentity
	}
	target := filepath.Join(dir, name)
	if initOnly {
		// Publish complete bytes without replacing a key written by another process.
		if err := os.Link(f.Name(), target); err != nil && !errors.Is(err, os.ErrExist) {
			return errIdentity
		}
		return nil
	}
	if err := os.Rename(f.Name(), target); err != nil {
		return errIdentity
	}
	return nil
}

func readState(path string, value any) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err == nil && len(raw) <= 4096 {
		json.Unmarshal(raw, value)
	}
}

func writeState(dir, name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return errIdentity
	}
	return atomicFile(dir, name, raw, false)
}

func identity(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errIdentity
	}
	seed, err := io.ReadAll(io.LimitReader(f, ed25519.SeedSize+1))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errIdentity
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

type savedProof struct {
	Fingerprint string `json:"fingerprint"`
	Nonce       uint64 `json:"nonce"`
}

func (c *Client) prepare(ctx context.Context, difficulty int) (ed25519.PrivateKey, uint64, error) {
	select {
	case c.identitySlot <- struct{}{}:
		defer func() { <-c.identitySlot }()
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	path := filepath.Join(c.directory, "identity")
	key, err := identity(path)
	if errors.Is(err, os.ErrNotExist) {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, 0, err
		}
		if err := atomicFile(c.directory, "identity", seed, true); err != nil {
			return nil, 0, err
		}
		key, err = identity(path)
	}
	if err != nil {
		return nil, 0, errIdentity
	}
	pub := key.Public().(ed25519.PublicKey)
	fp := protocol.Fingerprint(pub)
	var prior savedProof
	readState(filepath.Join(c.directory, "proof.json"), &prior)
	if prior.Fingerprint == fp && protocol.ProofBits(c.config.Product, pub, prior.Nonce) >= difficulty {
		return key, prior.Nonce, nil
	}
	var start [8]byte
	if _, err := rand.Read(start[:]); err != nil {
		return nil, 0, err
	}
	budget := min(c.config.MaxProofHashes, uint64(8)<<difficulty)
	nonce, err := protocol.Grind(ctx, c.config.Product, pub, difficulty, binary.BigEndian.Uint64(start[:]), budget)
	if err != nil {
		return nil, 0, err
	}
	if err := writeState(c.directory, "proof.json", savedProof{fp, nonce}); err != nil {
		return nil, 0, err
	}
	return key, nonce, nil
}
