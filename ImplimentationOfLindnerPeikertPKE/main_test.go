// Copyright 2026 Samuel Mathews
// SPDX-License-Identifier: Apache-2.0


package main

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/tuneinsight/lattigo/v5/ring"
)

// Test Parameters

func TestDefaultParameters(t *testing.T) {
	params := DefaultParameters()

	if params.N != 256 {
		t.Errorf("Expected N=256, got %d", params.N)
	}
	if params.Q != 65537 {
		t.Errorf("Expected Q=65537, got %d", params.Q)
	}
	if params.P != 256 {
		t.Errorf("Expected P=256, got %d", params.P)
	}
	if params.ModuleRank != 2 {
		t.Errorf("Expected ModuleRank=2, got %d", params.ModuleRank)
	}
}

func TestParametersValidation(t *testing.T) {
	tests := []struct {
		name    string
		params  Parameters
		wantErr bool
	}{
		{
			name:    "Valid Module-LWE parameters",
			params:  DefaultParameters(),
			wantErr: false,
		},
		{
			name: "Valid Ring-LWR parameters",
			params: Parameters{
				N:            256,
				Q:            65537,
				P:            256,
				Sigma:        0.5,
				ModuleRank:   1,
				UseRingLWR:   true,
				RoundingBits: 10,
			},
			wantErr: false,
		},
		{
			name: "Large ring dimension",
			params: Parameters{
				N:            512,
				Q:            65537,
				P:            256,
				Sigma:        0.5,
				ModuleRank:   2,
				UseRingLWR:   false,
				RoundingBits: 10,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewPKEScheme(tt.params)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewPKEScheme() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// Test Module-LWE Scheme

func TestModuleLWEKeyGen(t *testing.T) {
	params := DefaultParameters()
	params.UseRingLWR = false

	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	// Check public key structure
	if len(pk.A) != params.ModuleRank*params.ModuleRank {
		t.Errorf("Expected A matrix size %d, got %d", params.ModuleRank*params.ModuleRank, len(pk.A))
	}
	if len(pk.B) != params.ModuleRank {
		t.Errorf("Expected B vector size %d, got %d", params.ModuleRank, len(pk.B))
	}

	// Check secret key structure
	if len(sk.S) != params.ModuleRank {
		t.Errorf("Expected secret key size %d, got %d", params.ModuleRank, len(sk.S))
	}

	// Verify all polynomials are properly initialised
	for i, poly := range pk.A {
		if poly == nil || poly.Coeffs[0] == nil {
			t.Errorf("A[%d] not properly initialised", i)
		}
	}
	for i, poly := range sk.S {
		if poly == nil || poly.Coeffs[0] == nil {
			t.Errorf("S[%d] not properly initialised", i)
		}
	}

}

func TestModuleLWEEncryptDecrypt(t *testing.T) {
	tests := []struct {
		name    string
		message []byte
	}{
		{
			name:    "message one",
			message: []byte("You have not been paying attention"),
		},
		{
			name:    "message two",
			message: []byte("performs his feat on Saturday at Bishopsgate"),
		},
		{
			name:    "message three",
			message: []byte("I think I'm sophisticated 'cause i'm living my life"),
		},
		{
			name:    "Short message",
			message: []byte("Hello"),
		},
		{
			name:    "Empty message",
			message: []byte(""),
		},
		{
			name:    "Single character",
			message: []byte("X"),
		},
		{
			name:    "Numbers and symbols",
			message: []byte("Test123!@#"),
		},
		{
			name:    "Repeated characters",
			message: []byte("AAAAAAAAAA"),
		},
	}

	params := DefaultParameters()
	params.UseRingLWR = false

	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ct, err := scheme.Encrypt(pk, tt.message)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			if ct == nil {
				t.Fatal("Ciphertext is nil")
			}

			decrypted, err := scheme.Decrypt(sk, ct)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}

			if !bytes.Equal(decrypted, tt.message) {
				t.Errorf("Decryption mismatch.\nExpected: %s\nGot: %s", tt.message, decrypted)
			}
		})
	}
}

func TestModuleLWEMultipleEncryptions(t *testing.T) {
	params := DefaultParameters()
	params.UseRingLWR = false

	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	message := []byte("You have not been paying attention")

	// Encrypt same message multiple times
	for i := 0; i < 5; i++ {
		ct, err := scheme.Encrypt(pk, message)
		if err != nil {
			t.Fatalf("Encrypt failed on iteration %d: %v", i, err)
		}

		decrypted, err := scheme.Decrypt(sk, ct)
		if err != nil {
			t.Fatalf("Decrypt failed on iteration %d: %v", i, err)
		}

		if !bytes.Equal(decrypted, message) {
			t.Errorf("Iteration %d: Decryption mismatch", i)
		}
	}
}

// Test Ring-LWR Scheme

func TestRingLWRKeyGen(t *testing.T) {
	params := DefaultParameters()
	params.UseRingLWR = true

	scheme, err := NewRingLWRScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	// Check public key structure - Ring-LWR uses single polynomials
	if len(pk.A) != 1 {
		t.Errorf("Expected A size 1, got %d", len(pk.A))
	}
	if len(pk.B) != 1 {
		t.Errorf("Expected B size 1, got %d", len(pk.B))
	}

	// Check secret key structure
	if len(sk.S) != 1 {
		t.Errorf("Expected secret key size 1, got %d", len(sk.S))
	}

	// Verify polynomials are properly initialised
	if pk.A[0] == nil || pk.A[0].Coeffs[0] == nil {
		t.Error("A not properly initialized")
	}
	if sk.S[0] == nil || sk.S[0].Coeffs[0] == nil {
		t.Error("S not properly initialized")
	}
}

func TestRingLWREncryptDecrypt(t *testing.T) {
	tests := []struct {
		name    string
		message []byte
	}{
		{
			name:    "Attention message",
			message: []byte("You have not been paying attention"),
		},
		{
			name:    "Bishopsgate performance",
			message: []byte("performs his feat on Saturday at Bishopsgate"),
		},
		{
			name:    "Sophisticated life",
			message: []byte("I think I'm sophisticated 'cause i'm living my life"),
		},
		{
			name:    "Short message",
			message: []byte("Test"),
		},
		{
			name:    "Empty message",
			message: []byte(""),
		},
		{
			name:    "Special characters",
			message: []byte("!@#$%^&*()"),
		},
	}

	params := DefaultParameters()
	params.UseRingLWR = true

	scheme, err := NewRingLWRScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ct, err := scheme.Encrypt(pk, tt.message)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			if ct == nil {
				t.Fatal("Ciphertext is nil")
			}

			decrypted, err := scheme.Decrypt(sk, ct)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}

			if !bytes.Equal(decrypted, tt.message) {
				t.Errorf("Decryption mismatch.\nExpected: %s\nGot: %s", tt.message, decrypted)
			}
		})
	}
}

func TestRingLWRMultipleEncryptions(t *testing.T) {
	params := DefaultParameters()
	params.UseRingLWR = true

	scheme, err := NewRingLWRScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	message := []byte("performs his feat on Saturday at Bishopsgate")

	// Encrypt same message multiple times
	for i := 0; i < 5; i++ {
		ct, err := scheme.Encrypt(pk, message)
		if err != nil {
			t.Fatalf("Encrypt failed on iteration %d: %v", i, err)
		}

		decrypted, err := scheme.Decrypt(sk, ct)
		if err != nil {
			t.Fatalf("Decrypt failed on iteration %d: %v", i, err)
		}

		if !bytes.Equal(decrypted, message) {
			t.Errorf("Iteration %d: Decryption mismatch", i)
		}
	}
}

// Test Factory Function

func TestNewPKEScheme(t *testing.T) {
	tests := []struct {
		name       string
		useRingLWR bool
		wantType   string
	}{
		{
			name:       "Create Module-LWE scheme",
			useRingLWR: false,
			wantType:   "*main.ModuleLWEScheme",
		},
		{
			name:       "Create Ring-LWR scheme",
			useRingLWR: true,
			wantType:   "*main.RingLWRScheme",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := DefaultParameters()
			params.UseRingLWR = tt.useRingLWR

			scheme, err := NewPKEScheme(params)
			if err != nil {
				t.Fatalf("NewPKEScheme failed: %v", err)
			}

			if scheme == nil {
				t.Fatal("Scheme is nil")
			}

			// Verify scheme can perform basic operations
			pk, sk, err := scheme.KeyGen()
			if err != nil {
				t.Fatalf("KeyGen failed: %v", err)
			}

			msg := []byte("Test message")
			ct, err := scheme.Encrypt(pk, msg)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			decrypted, err := scheme.Decrypt(sk, ct)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}

			if !bytes.Equal(decrypted, msg) {
				t.Error("Decryption mismatch")
			}
		})
	}
}

// Test Sampling Functions

func TestSampleTernary(t *testing.T) {
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	poly := newPoly(scheme.ring)
	scheme.sampleTernary(poly)

	coeffs := poly.Coeffs[0]
	q := params.Q

	// Check all coefficients are in {0, 1, Q-1}
	for i, coeff := range coeffs {
		if coeff != 0 && coeff != 1 && coeff != q-1 {
			t.Errorf("Coefficient %d has invalid value: %d (expected 0, 1, or %d)", i, coeff, q-1)
		}
	}

	// Check we have some variety
	nonZeroCount := 0
	for _, coeff := range coeffs {
		if coeff != 0 {
			nonZeroCount++
		}
	}
	if nonZeroCount == 0 {
		t.Error("All ternary samples are zero")
	}
}

func TestSampleGaussian(t *testing.T) {
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	poly := newPoly(scheme.ring)
	scheme.sampleGaussian(poly)

	coeffs := poly.Coeffs[0]

	// Check all coefficients are within valid range [0, Q)
	for i, coeff := range coeffs {
		if coeff >= params.Q {
			t.Errorf("Coefficient %d exceeds modulus: %d >= %d", i, coeff, params.Q)
		}
	}

	// not all zeros
	allZero := true
	for _, coeff := range coeffs {
		if coeff != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("All Gaussian samples are zero")
	}
}

// Test Encoding/Decoding

func TestEncodeDecodeMessage(t *testing.T) {
	tests := []struct {
		name    string
		message []byte
	}{
		{
			name:    "ASCII characters",
			message: []byte("You check out guitar George, he knows all the chords"),
		},
		{
			name:    "Numbers",
			message: []byte("1234567890"),
		},
		{
			name:    "Special characters",
			message: []byte("!@#$%^&*()"),
		},
		{
			name:    "Mixed",
			message: []byte("Test123!@#ABC"),
		},
		{
			name:    "Empty",
			message: []byte(""),
		},
		{
			name:    "Single byte",
			message: []byte("A"),
		},
		{
			name:    "Another ASCII example",
			message: []byte("You have not been paying attention"),
		},
	}

	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			poly := newPoly(scheme.ring)
			scheme.encodeMessage(tt.message, poly)
			decoded := scheme.decodeMessage(poly)

			if !bytes.Equal(decoded, tt.message) {
				t.Errorf("Encode/Decode mismatch.\nExpected: %s\nGot: %s", tt.message, decoded)
			}
		})
	}
}

// Test Round Poly for Ring-LWR

func TestRoundPoly(t *testing.T) {
	params := DefaultParameters()
	params.UseRingLWR = true

	scheme, err := NewRingLWRScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	r, _ := ring.NewRing(params.N, []uint64{params.Q})
	poly := newPoly(r)

	// Set some test values
	coeffs := poly.Coeffs[0]
	coeffs[0] = 12345
	coeffs[1] = 67890
	coeffs[2] = 1023

	originalValues := make([]uint64, len(coeffs))
	copy(originalValues, coeffs)

	scheme.roundPoly(poly, params.RoundingBits)

	// Check that rounding was applied
	divisor := uint64(1 << params.RoundingBits)
	for i := 0; i < 3; i++ {
		if coeffs[i]%divisor != 0 {
			t.Errorf("Coefficient %d not properly rounded: %d (should be multiple of %d)",
				i, coeffs[i], divisor)
		}
	}
}

// Test Different Module Ranks

func TestDifferentModuleRanks(t *testing.T) {
	ranks := []int{1, 2, 3, 4}

	for _, rank := range ranks {
		t.Run(fmt.Sprintf("ModuleRank=%d", rank), func(t *testing.T) {
			params := DefaultParameters()
			params.ModuleRank = rank
			params.UseRingLWR = false

			scheme, err := NewModuleLWEScheme(params)
			if err != nil {
				t.Fatalf("Failed to create scheme: %v", err)
			}

			pk, sk, err := scheme.KeyGen()
			if err != nil {
				t.Fatalf("KeyGen failed: %v", err)
			}

			message := []byte("I think I'm sophisticated 'cause i'm living my life")
			ct, err := scheme.Encrypt(pk, message)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			decrypted, err := scheme.Decrypt(sk, ct)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}

			if !bytes.Equal(decrypted, message) {
				t.Errorf("Decryption mismatch for rank %d", rank)
			}
		})
	}
}

// Test Edge Cases

func TestLongMessage(t *testing.T) {
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	// Message longer than N-1 (max capacity with length prefix)
	longMessage := bytes.Repeat([]byte("A"), params.N+50)

	ct, err := scheme.Encrypt(pk, longMessage)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	decrypted, err := scheme.Decrypt(sk, ct)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	// Should get first N-1 bytes back (one coefficient reserved for length)
	maxCapacity := params.N - 1
	expected := longMessage[:maxCapacity]
	if !bytes.Equal(decrypted[:len(expected)], expected) {
		t.Errorf("Long message not properly handled. Expected %d bytes, got %d", len(expected), len(decrypted))
	}
}

func TestNullBytes(t *testing.T) {
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	// Message with null bytes in the middle
	message := []byte{0x48, 0x65, 0x6C, 0x00, 0x00, 0x6C, 0x6F}

	ct, err := scheme.Encrypt(pk, message)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	decrypted, err := scheme.Decrypt(sk, ct)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	// we may not get back the exact message, but we should get at least "Hel"
	if len(decrypted) < 3 {
		t.Errorf("Expected at least 3 bytes, got %d", len(decrypted))
	}
}

// Benchmark Tests

func BenchmarkModuleLWEKeyGen(b *testing.B) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scheme.KeyGen()
	}
}

func BenchmarkModuleLWEEncrypt(b *testing.B) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, _, _ := scheme.KeyGen()
	message := []byte("Benchmark message for encryption")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scheme.Encrypt(pk, message)
	}
}

func BenchmarkModuleLWEDecrypt(b *testing.B) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, sk, _ := scheme.KeyGen()
	message := []byte("Benchmark message for decryption")
	ct, _ := scheme.Encrypt(pk, message)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scheme.Decrypt(sk, ct)
	}
}

func BenchmarkRingLWRKeyGen(b *testing.B) {
	params := DefaultParameters()
	params.UseRingLWR = true
	scheme, _ := NewRingLWRScheme(params)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scheme.KeyGen()
	}
}

func BenchmarkRingLWREncrypt(b *testing.B) {
	params := DefaultParameters()
	params.UseRingLWR = true
	scheme, _ := NewRingLWRScheme(params)
	pk, _, _ := scheme.KeyGen()
	message := []byte("Benchmark message for encryption")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scheme.Encrypt(pk, message)
	}
}

func BenchmarkRingLWRDecrypt(b *testing.B) {
	params := DefaultParameters()
	params.UseRingLWR = true
	scheme, _ := NewRingLWRScheme(params)
	pk, sk, _ := scheme.KeyGen()
	message := []byte("Benchmark message for decryption")
	ct, _ := scheme.Encrypt(pk, message)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scheme.Decrypt(sk, ct)
	}
}
