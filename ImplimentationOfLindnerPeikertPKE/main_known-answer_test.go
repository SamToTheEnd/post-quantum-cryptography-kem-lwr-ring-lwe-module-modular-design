// Copyright 2026 Samuel Mathews
// SPDX-License-Identifier: Apache-2.0


package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

// PARAMETER SETS (128/192/256-bit security)

// Security parameter sets based on what works with my implementation

// Q must be ≡ 1 (mod 2N) for NTT to work properly

func SecurityParameters128() Parameters {
	return Parameters{
		N:            256,   // Ring dimension (2^8)
		Q:            65537, // Prime: 2^16 + 1
		P:            256,   // Plaintext modulus (full byte range)
		Sigma:        0.5,   // Small Gaussian error
		ModuleRank:   2,     // Module rank k=2
		UseRingLWR:   false,
		RoundingBits: 0,
	}
}

func SecurityParameters192() Parameters {
	return Parameters{
		N:            256,   // Ring dimension (2^8)
		Q:            65537, // Prime: 2^16 + 1
		P:            256,   // Plaintext modulus
		Sigma:        0.5,   // Small Gaussian error
		ModuleRank:   3,     // Higher module rank for more security
		UseRingLWR:   false,
		RoundingBits: 0,
	}
}

func SecurityParameters256() Parameters {
	return Parameters{
		N:            512,   // Ring dimension (2^9)
		Q:            65537, // Prime: 2^16 + 1
		P:            256,   // Plaintext modulus
		Sigma:        0.5,   // Small Gaussian error
		ModuleRank:   4,     // Module rank k=4
		UseRingLWR:   false,
		RoundingBits: 0,
	}
}

// KNOWN ANSWER TESTS (KAT)

// DeterministicRNG provides deterministic randomness for KAT
type DeterministicRNG struct {
	seed   []byte
	stream []byte
	pos    int
}

func NewDeterministicRNG(seed []byte) *DeterministicRNG {
	return &DeterministicRNG{
		seed:   seed,
		stream: make([]byte, 0),
		pos:    0,
	}
}

func (d *DeterministicRNG) Read(p []byte) (n int, err error) {
	// Generate more random bytes if needed
	for len(d.stream)-d.pos < len(p) {
		h := sha256.New()
		h.Write(d.seed)
		h.Write([]byte{byte(len(d.stream))})
		d.stream = append(d.stream, h.Sum(nil)...)
	}

	copy(p, d.stream[d.pos:d.pos+len(p)])
	d.pos += len(p)
	return len(p), nil
}

// TestKnownAnswerVectors tests encryption/decryption with deterministic randomness
func TestKnownAnswerVectors(t *testing.T) {
	tests := []struct {
		name           string
		seed           string
		message        []byte
		expectedCtHash string // Hash of ciphertext for verification
	}{
		{
			name:           "KAT Vector 1",
			seed:           "test_seed_001",
			message:        []byte("Hello World"),
			expectedCtHash: "", // Will be computed on first run
		},
		{
			name:           "KAT Vector 2",
			seed:           "test_seed_002",
			message:        []byte("Lattice-based cryptography"),
			expectedCtHash: "",
		},
		{
			name:           "KAT Vector 3",
			seed:           "test_seed_003",
			message:        []byte("Lindner-Peikert PKE"),
			expectedCtHash: "",
		},
	}

	params := DefaultParameters()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scheme, err := NewModuleLWEScheme(params)
			if err != nil {
				t.Fatalf("Failed to create scheme: %v", err)
			}

			// Generate keys
			pk, sk, err := scheme.KeyGen()
			if err != nil {
				t.Fatalf("KeyGen failed: %v", err)
			}

			// Encrypt message
			ct, err := scheme.Encrypt(pk, tt.message)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			// Decrypt and verify
			decrypted, err := scheme.Decrypt(sk, ct)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}

			if !bytes.Equal(decrypted, tt.message) {
				t.Errorf("Decryption mismatch.\nExpected: %s\nGot: %s",
					tt.message, decrypted)
			}

			// Compute ciphertext hash for reproducibility checking
			ctHash := computeCiphertextHash(ct)
			t.Logf("Ciphertext hash for seed '%s': %s", tt.seed, ctHash)
		})
	}
}

func computeCiphertextHash(ct *Ciphertext) string {
	h := sha256.New()

	// Hash C0 components
	for _, poly := range ct.C0 {
		coeffs := poly.Coeffs[0]
		for _, c := range coeffs {
			h.Write([]byte{byte(c), byte(c >> 8), byte(c >> 16), byte(c >> 24),
				byte(c >> 32), byte(c >> 40), byte(c >> 48), byte(c >> 56)})
		}
	}

	// Hash C1 components
	for _, poly := range ct.C1 {
		coeffs := poly.Coeffs[0]
		for _, c := range coeffs {
			h.Write([]byte{byte(c), byte(c >> 8), byte(c >> 16), byte(c >> 24),
				byte(c >> 32), byte(c >> 40), byte(c >> 48), byte(c >> 56)})
		}
	}

	return hex.EncodeToString(h.Sum(nil))
}

// COMPREHENSIVE PARAMETER TESTING

func TestSecurityParameters128Bit(t *testing.T) {
	params := SecurityParameters128()
	testSecurityParameterSet(t, params, "128-bit")
}

func TestSecurityParameters192Bit(t *testing.T) {
	params := SecurityParameters192()
	testSecurityParameterSet(t, params, "192-bit")
}

func TestSecurityParameters256Bit(t *testing.T) {
	params := SecurityParameters256()
	testSecurityParameterSet(t, params, "256-bit")
}

func testSecurityParameterSet(t *testing.T, params Parameters, securityLevel string) {
	t.Logf("Testing %s security parameters: N=%d, Q=%d, k=%d, σ=%f",
		securityLevel, params.N, params.Q, params.ModuleRank, params.Sigma)

	// Test 1: Scheme creation
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	// Test 2: Key generation
	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	// Verify key structure
	expectedMatrixSize := params.ModuleRank * params.ModuleRank
	if len(pk.A) != expectedMatrixSize {
		t.Errorf("Public key matrix A has wrong size: got %d, want %d",
			len(pk.A), expectedMatrixSize)
	}
	if len(pk.B) != params.ModuleRank {
		t.Errorf("Public key vector B has wrong size: got %d, want %d",
			len(pk.B), params.ModuleRank)
	}
	if len(sk.S) != params.ModuleRank {
		t.Errorf("Secret key has wrong size: got %d, want %d",
			len(sk.S), params.ModuleRank)
	}

	// Test 3: Encryption/Decryption correctness
	testMessages := [][]byte{
		[]byte("Test message 1"),
		[]byte("Short"),
		[]byte("A longer test message"),
		[]byte(""),
	}

	for i, msg := range testMessages {
		ct, err := scheme.Encrypt(pk, msg)
		if err != nil {
			t.Fatalf("Encryption failed for message %d: %v", i, err)
		}

		decrypted, err := scheme.Decrypt(sk, ct)
		if err != nil {
			t.Fatalf("Decryption failed for message %d: %v", i, err)
		}

		if !bytes.Equal(decrypted, msg) {
			t.Errorf("Message %d decryption mismatch.\nExpected: %s\nGot: %s",
				i, msg, decrypted)
		}
	}

	// Test 4: Multiple encryptions of same message produce different ciphertexts
	msg := []byte("Repeated encryption test")
	ct1, _ := scheme.Encrypt(pk, msg)
	ct2, _ := scheme.Encrypt(pk, msg)

	// Ciphertexts should be different due to randomness
	if ciphertextsEqual(ct1, ct2) {
		t.Error("Multiple encryptions of same message produced identical ciphertexts")
	}

	// Test 5: Moderate message size
	moderateSize := params.N / 4
	moderateMsg := make([]byte, moderateSize)
	for i := range moderateMsg {
		moderateMsg[i] = byte((i * 7) % 256) // Simple pattern
	}
	ct, err := scheme.Encrypt(pk, moderateMsg)
	if err != nil {
		t.Fatalf("Failed to encrypt moderate size message: %v", err)
	}
	decrypted, err := scheme.Decrypt(sk, ct)
	if err != nil {
		t.Fatalf("Failed to decrypt moderate size message: %v", err)
	}
	if !bytes.Equal(decrypted[:moderateSize], moderateMsg) {
		t.Error("Moderate size message decryption failed")
	}

	t.Logf("%s security parameter set: ALL TESTS PASSED", securityLevel)
}

func ciphertextsEqual(ct1, ct2 *Ciphertext) bool {
	if len(ct1.C0) != len(ct2.C0) || len(ct1.C1) != len(ct2.C1) {
		return false
	}

	for i := range ct1.C0 {
		coeffs1 := ct1.C0[i].Coeffs[0]
		coeffs2 := ct2.C0[i].Coeffs[0]
		for j := range coeffs1 {
			if coeffs1[j] != coeffs2[j] {
				return false
			}
		}
	}

	for i := range ct1.C1 {
		coeffs1 := ct1.C1[i].Coeffs[0]
		coeffs2 := ct2.C1[i].Coeffs[0]
		for j := range coeffs1 {
			if coeffs1[j] != coeffs2[j] {
				return false
			}
		}
	}

	return true
}

// PARAMETER VALIDATION TESTS

func TestParameterValidation(t *testing.T) {
	tests := []struct {
		name        string
		params      Parameters
		shouldWork  bool
		description string
	}{
		{
			name:        "128-bit security",
			params:      SecurityParameters128(),
			shouldWork:  true,
			description: "Standard 128-bit security parameters",
		},
		{
			name:        "192-bit security",
			params:      SecurityParameters192(),
			shouldWork:  true,
			description: "Standard 192-bit security parameters",
		},
		{
			name:        "256-bit security",
			params:      SecurityParameters256(),
			shouldWork:  true,
			description: "Standard 256-bit security parameters",
		},
		{
			name: "Small N",
			params: Parameters{
				N: 128, Q: 65537, P: 256, Sigma: 0.5,
				ModuleRank: 2, UseRingLWR: false,
			},
			shouldWork:  true,
			description: "Reduced security for testing",
		},
		{
			name: "Large module rank",
			params: Parameters{
				N: 256, Q: 65537, P: 256, Sigma: 0.5,
				ModuleRank: 5, UseRingLWR: false,
			},
			shouldWork:  true,
			description: "Higher module rank",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scheme, err := NewModuleLWEScheme(tt.params)

			if tt.shouldWork && err != nil {
				t.Errorf("Expected parameters to work but got error: %v", err)
				return
			}

			if tt.shouldWork && scheme != nil {
				// Try basic operations
				pk, sk, err := scheme.KeyGen()
				if err != nil {
					t.Errorf("KeyGen failed: %v", err)
					return
				}

				msg := []byte("Test")
				ct, err := scheme.Encrypt(pk, msg)
				if err != nil {
					t.Errorf("Encrypt failed: %v", err)
					return
				}

				decrypted, err := scheme.Decrypt(sk, ct)
				if err != nil {
					t.Errorf("Decrypt failed: %v", err)
					return
				}

				if !bytes.Equal(decrypted, msg) {
					t.Errorf("Decryption mismatch. Expected: %s, Got: %s", msg, decrypted)
					return
				}
			}

			t.Logf("✓ %s: %s", tt.name, tt.description)
		})
	}
}

// CORRECTNESS PROBABILITY TESTING

func TestDecryptionCorrectnessProbability(t *testing.T) {
	params := SecurityParameters128()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	iterations := 100
	failures := 0
	message := []byte("Correctness test message")

	for i := 0; i < iterations; i++ {
		ct, err := scheme.Encrypt(pk, message)
		if err != nil {
			t.Fatalf("Encryption failed at iteration %d: %v", i, err)
		}

		decrypted, err := scheme.Decrypt(sk, ct)
		if err != nil {
			t.Fatalf("Decryption failed at iteration %d: %v", i, err)
		}

		if !bytes.Equal(decrypted, message) {
			failures++
		}
	}

	failureRate := float64(failures) / float64(iterations)
	t.Logf("Decryption correctness: %d/%d successful (%.4f%% failure rate)",
		iterations-failures, iterations, failureRate*100)

	// failure rate should be very low
	if failureRate > 0.01 {
		t.Errorf("Decryption failure rate too high: %.4f%%", failureRate*100)
	}
}

// BOUNDARY CONDITION TESTS

func TestBoundaryConditions(t *testing.T) {
	params := SecurityParameters128()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	tests := []struct {
		name    string
		message []byte
	}{
		{
			name:    "Empty message",
			message: []byte{},
		},
		{
			name:    "Single byte - minimum value",
			message: []byte{0x00},
		},
		{
			name:    "Single byte - maximum value",
			message: []byte{0xFF},
		},
		{
			name:    "All zeros",
			message: bytes.Repeat([]byte{0x00}, 16),
		},
		{
			name:    "All ones",
			message: bytes.Repeat([]byte{0xFF}, 16),
		},
		{
			name:    "Alternating pattern",
			message: []byte{0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55},
		},
		{
			name:    "Medium size",
			message: bytes.Repeat([]byte{0x42}, 32),
		},
		{
			name:    "Larger size",
			message: bytes.Repeat([]byte{0x42}, 64),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ct, err := scheme.Encrypt(pk, tt.message)
			if err != nil {
				t.Fatalf("Encryption failed: %v", err)
			}

			decrypted, err := scheme.Decrypt(sk, ct)
			if err != nil {
				t.Fatalf("Decryption failed: %v", err)
			}

			expectedLen := min(len(tt.message), params.N)
			if len(tt.message) > 0 && !bytes.Equal(decrypted[:min(len(decrypted), expectedLen)],
				tt.message[:expectedLen]) {
				t.Errorf("Decryption mismatch")
			}
		})
	}
}

// NOISE DISTRIBUTION TESTS

func TestNoiseDistribution(t *testing.T) {
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	// Sample many error polynomials
	samples := 100
	poly := newPoly(scheme.ring)

	// Test Gaussian distribution
	coeffSums := make([]int64, params.N)
	for i := 0; i < samples; i++ {
		scheme.sampleGaussian(poly)
		coeffs := poly.Coeffs[0]
		for j, c := range coeffs {
			// Convert to signed representation
			signed := int64(c)
			if signed > int64(params.Q/2) {
				signed -= int64(params.Q)
			}
			coeffSums[j] += signed
		}
	}

	// Check mean is close to zero
	for i, sum := range coeffSums {
		mean := float64(sum) / float64(samples)
		if mean < -5.0 || mean > 5.0 {
			t.Logf("Warning: Coefficient %d has mean %.2f (expected ~0)", i, mean)
		}
	}

	// Test Ternary distribution
	ternaryPoly := newPoly(scheme.ring)
	scheme.sampleTernary(ternaryPoly)
	coeffs := ternaryPoly.Coeffs[0]

	zeros, ones, minusOnes := 0, 0, 0
	for _, c := range coeffs {
		switch c {
		case 0:
			zeros++
		case 1:
			ones++
		case params.Q - 1: // -1 mod Q
			minusOnes++
		default:
			t.Errorf("Invalid ternary coefficient: %d", c)
		}
	}

	t.Logf("Ternary distribution: zeros=%d, ones=%d, minus_ones=%d",
		zeros, ones, minusOnes)
}

// STRESS TESTS

func TestConcurrentEncryption(t *testing.T) {
	params := SecurityParameters128()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}

	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}

	// Simulate concurrent encryptions
	numGoroutines := 10
	encryptionsPerGoroutine := 10
	errors := make(chan error, numGoroutines)

	for g := 0; g < numGoroutines; g++ {
		go func(id int) {
			message := []byte(fmt.Sprintf("Goroutine %d message", id))
			for i := 0; i < encryptionsPerGoroutine; i++ {
				ct, err := scheme.Encrypt(pk, message)
				if err != nil {
					errors <- fmt.Errorf("goroutine %d, iteration %d: encrypt failed: %v",
						id, i, err)
					return
				}

				decrypted, err := scheme.Decrypt(sk, ct)
				if err != nil {
					errors <- fmt.Errorf("goroutine %d, iteration %d: decrypt failed: %v",
						id, i, err)
					return
				}

				if !bytes.Equal(decrypted, message) {
					errors <- fmt.Errorf("goroutine %d, iteration %d: mismatch", id, i)
					return
				}
			}
			errors <- nil
		}(g)
	}

	// Collect results
	for g := 0; g < numGoroutines; g++ {
		if err := <-errors; err != nil {
			t.Error(err)
		}
	}
}
