// Copyright 2026 Samuel Mathews
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"testing"
)

// Run all examples with: go test -v -run TestExample

// TestExample1_BasicKEM demonstrates the simplest possible KEM usage.
func TestExample1_BasicKEM(t *testing.T) {
	fmt.Println("\nExample 1: Basic KEM Usage")

	// 1. Setup: Choose security parameters
	params := SecurityParameters128()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	// 2. Bob generates a keypair and publishes ek (encapsulation key)
	ek, dk, _ := kem.KEMKeyGen()
	fmt.Println("Bob generated keypair")

	// 3. Alice encapsulates to create a shared secret
	sharedSecret, kemCT, _ := kem.KEMEncaps(ek)
	fmt.Printf("Alice encapsulated. Shared secret: %s...\n",
		hex.EncodeToString(sharedSecret[:8]))

	// 4. Alice sends kemCT to Bob (this is public, can go over insecure channel)

	// 5. Bob decapsulates using his private key
	recoveredSecret := kem.KEMDecaps(ek, dk, kemCT)
	fmt.Printf("Bob decapsulated. Recovered secret: %s...\n",
		hex.EncodeToString(recoveredSecret[:8]))

	// 6. Verify they match
	if sharedSecret != recoveredSecret {
		t.Fatal("Shared secrets don't match!")
	}
	fmt.Println("Shared secrets match! Secure channel established.")
}

// TestExample2_HybridEncryption shows hybrid encryption with AES-GCM.
func TestExample2_HybridEncryption(t *testing.T) {
	fmt.Println("\nExample 2: KEM + Symmetric Encryption (Hybrid)")

	params := SecurityParameters256()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	ek, dk, _ := kem.KEMKeyGen()

	plaintext := []byte("There's panic at London Heathrow")
	fmt.Printf("Alice's plaintext: %s\n", plaintext)

	//  Alice's Side
	sharedSecret, kemCT, _ := kem.KEMEncaps(ek)
	block, _ := aes.NewCipher(sharedSecret[:])
	aesGCM, _ := cipher.NewGCM(block)
	nonce := make([]byte, aesGCM.NonceSize())
	io.ReadFull(rand.Reader, nonce)
	ciphertext := aesGCM.Seal(nil, nonce, plaintext, nil)
	fmt.Printf(" Alice encrypted. Ciphertext length: %d bytes\n", len(ciphertext))

	// === Bob's side ===
	recoveredSecret := kem.KEMDecaps(ek, dk, kemCT)
	block2, _ := aes.NewCipher(recoveredSecret[:])
	aesGCM2, _ := cipher.NewGCM(block2)
	decryptedPlaintext, err := aesGCM2.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		t.Fatalf(" Decryption failed: %v", err)
	}

	fmt.Printf("Bob's decrypted plaintext: %s\n", decryptedPlaintext)

	if !bytes.Equal(plaintext, decryptedPlaintext) {
		t.Fatal("Hybrid encryption failed!")
	}
	fmt.Println("Hybrid encryption successful!")
}

// TestExample3_TamperedCiphertext demonstrates implicit rejection.
func TestExample3_TamperedCiphertext(t *testing.T) {
	fmt.Println("\nExample 3: Tampered Ciphertext (Implicit Rejection)")

	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	ek, dk, _ := kem.KEMKeyGen()

	correctSecret, kemCT, _ := kem.KEMEncaps(ek)
	fmt.Printf("Correct shared secret: %s...\n",
		hex.EncodeToString(correctSecret[:8]))

	// Deep copy and tamper
	tamperedCT := &KEMCiphertext{
		Inner: &Ciphertext{
			C0:     make([]*ringPoly, len(kemCT.Inner.C0)),
			C1:     make([]*ringPoly, len(kemCT.Inner.C1)),
			Params: kemCT.Inner.Params,
		},
	}
	for i, p := range kemCT.Inner.C0 {
		np := newPoly(ek.PKE.Ring)
		copy(np.Coeffs[0], p.Coeffs[0])
		tamperedCT.Inner.C0[i] = np
	}
	for i, p := range kemCT.Inner.C1 {
		np := newPoly(ek.PKE.Ring)
		copy(np.Coeffs[0], p.Coeffs[0])
		tamperedCT.Inner.C1[i] = np
	}
	tamperedCT.Inner.C1[0].Coeffs[0][10] += 1337
	tamperedCT.Bytes = SerializeCiphertext(tamperedCT.Inner)

	wrongSecret := kem.KEMDecaps(ek, dk, tamperedCT)
	fmt.Printf("Bob's recovered secret: %s...\n",
		hex.EncodeToString(wrongSecret[:8]))

	if correctSecret == wrongSecret {
		t.Fatal("Secrets should differ!")
	}
	fmt.Println("Secrets differ (as expected)")
	fmt.Println("Bob has no way to detect tampering (implicit rejection)")
	fmt.Println("This is a SECURITY FEATURE: prevents oracle attacks!")
}

// TestExample4_WrongKey demonstrates cross-key behavior.
func TestExample4_WrongKey(t *testing.T) {
	fmt.Println("\nExample 4: Decapsulation with Wrong Key")

	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	ekAlice, dkAlice, _ := kem.KEMKeyGen()
	ekEve, dkEve, _ := kem.KEMKeyGen()

	aliceSecret, kemCT, _ := kem.KEMEncaps(ekAlice)
	fmt.Printf("Alice's intended secret: %s...\n",
		hex.EncodeToString(aliceSecret[:8]))

	eveSecret := kem.KEMDecaps(ekEve, dkEve, kemCT)
	fmt.Printf("Eve's recovered secret:  %s...\n",
		hex.EncodeToString(eveSecret[:8]))

	bobSecret := kem.KEMDecaps(ekAlice, dkAlice, kemCT)
	fmt.Printf("Bob's recovered secret:  %s...\n",
		hex.EncodeToString(bobSecret[:8]))

	if aliceSecret != bobSecret {
		t.Fatal("Alice and Bob should share the same secret!")
	}
	fmt.Println("Alice and Bob share the same secret")

	if aliceSecret == eveSecret {
		t.Fatal("Eve should have a different secret!")
	}
	fmt.Println("Eve's secret is different (wrong key)")
	fmt.Println("Eve cannot tell her key was wrong (implicit rejection)")
}

// TestExample5_SecurityLevels shows different security levels.
func TestExample5_SecurityLevels(t *testing.T) {
	fmt.Println("\nExample 5: Different Security Levels")

	testWithParams := func(params Parameters, label string) {
		scheme, _ := NewModuleLWEScheme(params)
		fo := NewFOTransform(scheme)
		kem := NewKEM(fo)

		ek, dk, _ := kem.KEMKeyGen()
		ss, ct, _ := kem.KEMEncaps(ek)
		recovered := kem.KEMDecaps(ek, dk, ct)

		if ss != recovered {
			t.Errorf("%s: Round-trip failed", label)
		}
		fmt.Printf(" %s: Round-trip OK (N=%d, k=%d)\n",
			label, params.N, params.ModuleRank)
	}

	testWithParams(SecurityParameters128(), "128-bit security")
	testWithParams(SecurityParameters192(), "192-bit security")
	testWithParams(SecurityParameters256(), "256-bit security")
}
