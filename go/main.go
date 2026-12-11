// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Command circl-adapter signs and verifies a JSON batch with Cloudflare CIRCL.
package main

import (
	"encoding/hex"
	"encoding/json"
	"os"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// request carries hex-encoded FIPS 204 inputs for one operation.
type request struct {
	Op, Seed, Message, Context, Pk, Sig string
}

// must propagates adapter errors to the parent via a nonzero exit.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// run uses CIRCL's deterministic Scheme.Sign and packed binary key APIs.
func run(scheme sign.Scheme, r request) (answer any) {
	msg := must(hex.DecodeString(r.Message))
	opts := &sign.SignatureOpts{Context: string(must(hex.DecodeString(r.Context)))}
	switch r.Op {
	case "sign":
		// Scheme.Sign reports an overlong context by panicking with this sentinel.
		defer func() {
			if err := recover(); err != nil {
				if err != sign.ErrContextTooLong {
					panic(err)
				}
				answer = nil
			}
		}()
		pk, sk := scheme.DeriveKey(must(hex.DecodeString(r.Seed)))
		return map[string]string{
			"pk":  hex.EncodeToString(must(pk.MarshalBinary())),
			"sk":  hex.EncodeToString(must(sk.MarshalBinary())),
			"sig": hex.EncodeToString(scheme.Sign(sk, msg, opts)),
		}
	case "verify":
		pk, err := scheme.UnmarshalBinaryPublicKey(must(hex.DecodeString(r.Pk)))
		return err == nil && scheme.Verify(pk, msg, must(hex.DecodeString(r.Sig)), opts)
	default:
		panic("unknown operation")
	}
}

// main processes one batch for the requested parameter set.
func main() {
	schemes := map[string]sign.Scheme{"44": mldsa44.Scheme(), "65": mldsa65.Scheme(), "87": mldsa87.Scheme()}
	scheme := schemes[os.Args[1]]
	var requests []request
	if err := json.NewDecoder(os.Stdin).Decode(&requests); err != nil {
		panic(err)
	}
	answers := make([]any, len(requests))
	for i, r := range requests {
		answers[i] = run(scheme, r)
	}
	if err := json.NewEncoder(os.Stdout).Encode(answers); err != nil {
		panic(err)
	}
}
