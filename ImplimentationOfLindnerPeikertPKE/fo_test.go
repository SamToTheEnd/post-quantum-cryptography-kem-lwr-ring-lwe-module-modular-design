// Copyright 2026 Samuel Mathews
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// § 1  CoinStream

// TestCoinStreamDeterminism verifies that two CoinStreams with the same seed

// produce identical byte sequences.
func TestCoinStreamDeterminism(t *testing.T) {
	seed := sha256.Sum256([]byte("coinstream_test_seed"))

	cs1 := NewCoinStream(seed)
	cs2 := NewCoinStream(seed)

	buf1 := make([]byte, 1024)
	buf2 := make([]byte, 1024)
	cs1.Read(buf1)
	cs2.Read(buf2)

	if !bytes.Equal(buf1, buf2) {
		t.Fatal("Two CoinStreams with identical seed produced different output")
	}
}

// TestCoinStreamDifferentSeeds verifies that different seeds produce
// different streams (with overwhelming probability).
func TestCoinStreamDifferentSeeds(t *testing.T) {
	seed1 := sha256.Sum256([]byte("seed_alpha"))
	seed2 := sha256.Sum256([]byte("seed_beta"))

	cs1 := NewCoinStream(seed1)
	cs2 := NewCoinStream(seed2)

	buf1 := make([]byte, 256)
	buf2 := make([]byte, 256)
	cs1.Read(buf1)
	cs2.Read(buf2)

	if bytes.Equal(buf1, buf2) {
		t.Fatal("CoinStreams with different seeds produced identical output")
	}
}

// TestCoinStreamCrosesBlockBoundary reads exactly 32 bytes (one SHA-256 block) then one more byte.
func TestCoinStreamCrossesBlockBoundary(t *testing.T) {
	seed := sha256.Sum256([]byte("boundary_test"))
	cs := NewCoinStream(seed)

	// Read exactly one block
	block0 := make([]byte, 32)
	cs.Read(block0)

	// Read one more byte, this must come from block 1
	extra := make([]byte, 1)
	cs.Read(extra)

	// Recreate and read 33 bytes in one shot
	cs2 := NewCoinStream(seed)
	combined := make([]byte, 33)
	cs2.Read(combined)

	if !bytes.Equal(combined[:32], block0) || combined[32] != extra[0] {
		t.Fatal("CoinStream byte stream is not contiguous across block boundaries")
	}
}

//   Serialisation

// TestSerializeCiphertextDeterministic checks that serialising the same
// ciphertext twice yields identical bytes.
func TestSerializeCiphertextDeterministic(t *testing.T) {
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("scheme creation: %v", err)
	}
	pk, _, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	ct, err := scheme.Encrypt(pk, []byte("serialisation test"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	b1 := SerializeCiphertext(ct)
	b2 := SerializeCiphertext(ct)
	if !bytes.Equal(b1, b2) {
		t.Fatal("SerializeCiphertext is not deterministic")
	}
}

// TestSerializeSecretKeyDeterministic: same check for secret keys.
func TestSerializeSecretKeyDeterministic(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	_, sk, _ := scheme.KeyGen()

	b1 := SerializeSecretKey(sk)
	b2 := SerializeSecretKey(sk)
	if !bytes.Equal(b1, b2) {
		t.Fatal("SerializeSecretKey is not deterministic")
	}
}

// TestSerializeDifferentCiphertexts: two different ciphertexts must
// serialise to different byte strings.
func TestSerializeDifferentCiphertexts(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, _, _ := scheme.KeyGen()

	ct1, _ := scheme.Encrypt(pk, []byte("message A"))
	ct2, _ := scheme.Encrypt(pk, []byte("message B"))

	if bytes.Equal(SerializeCiphertext(ct1), SerializeCiphertext(ct2)) {
		t.Fatal("Different ciphertexts serialised to the same bytes")
	}
}

//  Hash-oracle domain separation

// TestHashOracleDomainSeparation ensures G, H, and K never collide on the
// same input payload because of their distinct tag bytes.
func TestHashOracleDomainSeparation(t *testing.T) {
	payload := []byte("shared payload for all three oracles")

	gOut := HashG(payload)
	hOut := HashH(payload)
	// K needs two arguments. use payload for both
	kOut := HashK(payload, payload)

	if gOut == hOut {
		t.Error("G and H collide on identical input — domain separation broken")
	}
	if gOut == kOut {
		t.Error("G and K collide on identical input — domain separation broken")
	}
	if hOut == kOut {
		t.Error("H and K collide on identical input — domain separation broken")
	}
}

// TestHashGDeterministic:  G(m) is the same every time for the same m.
func TestHashGDeterministic(t *testing.T) {
	m := []byte("deterministic seed message")
	if HashG(m) != HashG(m) {
		t.Fatal("HashG is not deterministic")
	}
}

//  Deterministic encryption reproducibility

// TestDeterministicEncryptReproducibility is the KEY property the FO

func TestDeterministicEncryptReproducibility(t *testing.T) {
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("scheme: %v", err)
	}
	pk, _, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	fo := NewFOTransform(scheme)
	msg := []byte("reproducibility check")
	seed := HashG(msg)

	ct1, err := fo.DeterministicEncrypt(pk, msg, seed)
	if err != nil {
		t.Fatalf("first encrypt: %v", err)
	}
	ct2, err := fo.DeterministicEncrypt(pk, msg, seed)
	if err != nil {
		t.Fatalf("second encrypt: %v", err)
	}

	if !CiphertextEqual(ct1, ct2) {
		t.Fatal("DeterministicEncrypt produced different ciphertexts for same (pk, msg, seed)")
	}
}

// TestDeterministicEncryptDifferentMessages: different messages with the same key must produce different ciphertexts.
func TestDeterministicEncryptDifferentMessages(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, _, _ := scheme.KeyGen()
	fo := NewFOTransform(scheme)

	msg1 := []byte("message one")
	msg2 := []byte("message two")

	ct1, _ := fo.DeterministicEncrypt(pk, msg1, HashG(msg1))
	ct2, _ := fo.DeterministicEncrypt(pk, msg2, HashG(msg2))

	if CiphertextEqual(ct1, ct2) {
		t.Fatal("Different messages produced identical ciphertexts")
	}
}

// TestDeterministicEncryptDecryptRoundTrip: the ciphertext produced by DeterministicEncrypt must decrypt back to the original message.
func TestDeterministicEncryptDecryptRoundTrip(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, sk, _ := scheme.KeyGen()
	fo := NewFOTransform(scheme)

	messages := [][]byte{
		[]byte("short"),
		[]byte("a somewhat longer test message for the FO layer"),
		[]byte(""),
		[]byte{0x00, 0x01, 0xFE, 0xFF},
	}

	for i, msg := range messages {
		seed := HashG(msg)
		ct, err := fo.DeterministicEncrypt(pk, msg, seed)
		if err != nil {
			t.Fatalf("msg %d encrypt: %v", i, err)
		}
		dec, err := scheme.Decrypt(sk, ct)
		if err != nil {
			t.Fatalf("msg %d decrypt: %v", i, err)
		}
		if !bytes.Equal(dec, msg) {
			t.Errorf("msg %d: got %q, want %q", i, dec, msg)
		}
	}
}

//  FO reencryption verification

// TestFOReencryptionAccept
func TestFOReencryptionAccept(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, sk, _ := scheme.KeyGen()
	fo := NewFOTransform(scheme)

	msg := []byte("re-encryption acceptance test")
	seed := HashG(msg)

	ct, _ := fo.DeterministicEncrypt(pk, msg, seed)

	mPrime, _ := scheme.Decrypt(sk, ct)
	seedPrime := HashG(mPrime)
	ctPrime, _ := fo.DeterministicEncrypt(pk, mPrime, seedPrime)

	if !CiphertextEqual(ct, ctPrime) {
		t.Fatal("Re-encryption check failed on a valid ciphertext (accept path)")
	}
}

//  FO implicit rejection

// TestFOImplicitRejectionOnTamperedCiphertext tampers with one coefficient
// in C1 and verifies that the re encryption check fails.

func TestFOImplicitRejectionOnTamperedCiphertext(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, sk, _ := scheme.KeyGen()
	fo := NewFOTransform(scheme)

	msg := []byte("tamper detection test")
	seed := HashG(msg)
	ct, _ := fo.DeterministicEncrypt(pk, msg, seed)

	//  flip a coefficient in C1[0]
	ct.C1[0].Coeffs[0][5] = (ct.C1[0].Coeffs[0][5] + 1337) % params.Q

	mPrime, _ := scheme.Decrypt(sk, ct)
	seedPrime := HashG(mPrime)
	ctPrime, _ := fo.DeterministicEncrypt(pk, mPrime, seedPrime)

	if CiphertextEqual(ct, ctPrime) {
		t.Fatal("Re-encryption check passed on a tampered ciphertext — implicit rejection did not trigger")
	}

	// Verify the two branches produce different shared secrets
	ctBytes := SerializeCiphertext(ct)
	skBytes := SerializeSecretKey(sk)

	ssAccept := HashH(ctBytes)
	ssReject := HashK(skBytes, ctBytes)

	if ssAccept == ssReject {
		t.Fatal("Accept and reject shared secrets collide (astronomically unlikely)")
	}
}

// TestFOImplicitRejectionOnTamperedC0
func TestFOImplicitRejectionOnTamperedC0(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, sk, _ := scheme.KeyGen()
	fo := NewFOTransform(scheme)

	msg := []byte("C0 tamper test")
	seed := HashG(msg)
	ct, _ := fo.DeterministicEncrypt(pk, msg, seed)

	ct.C0[0].Coeffs[0][10] = (ct.C0[0].Coeffs[0][10] + 42) % params.Q

	mPrime, _ := scheme.Decrypt(sk, ct)
	seedPrime := HashG(mPrime)
	ctPrime, _ := fo.DeterministicEncrypt(pk, mPrime, seedPrime)

	if CiphertextEqual(ct, ctPrime) {
		t.Fatal("Re-encryption passed after tampering C0")
	}
}

//  KEM full round-trip

// TestKEMRoundTrip is the primary integration test: Encaps then Decaps must
// produce the same shared secret.
func TestKEMRoundTrip(t *testing.T) {
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("scheme: %v", err)
	}
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	ek, dk, err := kem.KEMKeyGen()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	ssEnc, kemCT, err := kem.KEMEncaps(ek)
	if err != nil {
		t.Fatalf("encaps: %v", err)
	}

	ssDec := kem.KEMDecaps(ek, dk, kemCT)

	if ssEnc != ssDec {
		t.Fatalf("Shared secret mismatch.\nEncaps: %s\nDecaps: %s",
			hex.EncodeToString(ssEnc[:]),
			hex.EncodeToString(ssDec[:]))
	}
}

func TestKEMRoundTripMultiple(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	ek, dk, _ := kem.KEMKeyGen()

	iterations := 20
	failures := 0
	for i := 0; i < iterations; i++ {
		ssEnc, kemCT, err := kem.KEMEncaps(ek)
		if err != nil {
			t.Fatalf("iteration %d encaps: %v", i, err)
		}
		ssDec := kem.KEMDecaps(ek, dk, kemCT)
		if ssEnc != ssDec {
			failures++
			t.Logf("iteration %d: shared secret mismatch", i)
		}
	}

	t.Logf("KEM round-trip: %d/%d successful", iterations-failures, iterations)
	if failures > 0 {
		t.Errorf("%d/%d round-trips failed", failures, iterations)
	}
}

//  cross key rejection

func TestKEMDecapsCrossKey(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	// Keypair A (used for encapsulation)
	ekA, _, _ := kem.KEMKeyGen()
	ssEnc, kemCT, _ := kem.KEMEncaps(ekA)

	// Keypair B (used for decapsulation, wrong key)
	ekB, dkB, _ := kem.KEMKeyGen()

	ssDec := kem.KEMDecaps(ekB, dkB, kemCT)

	if ssEnc == ssDec {
		t.Fatal("Decaps with wrong key returned the correct shared secret, cross-key rejection failed")
	}
}

//   KEM implicit-rejection pseudorandomness

// TestKEMImplicitRejectionDistinctOutputs tampers the same ciphertext in two
// different ways and checks that the two rejection outputs differ.
func TestKEMImplicitRejectionDistinctOutputs(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	ek, dk, _ := kem.KEMKeyGen()
	_, kemCT, _ := kem.KEMEncaps(ek)

	// deepCopyCiphertext produces a fully independent copy so that tampering
	// one does not affect the other
	deepCopy := func(ct *Ciphertext) *Ciphertext {
		cp := &Ciphertext{Params: ct.Params}
		cp.C0 = make([]*ringPoly, len(ct.C0))
		for i, p := range ct.C0 {
			np := newPoly(ek.PKE.Ring)
			copy(np.Coeffs[0], p.Coeffs[0])
			cp.C0[i] = np
		}
		cp.C1 = make([]*ringPoly, len(ct.C1))
		for i, p := range ct.C1 {
			np := newPoly(ek.PKE.Ring)
			copy(np.Coeffs[0], p.Coeffs[0])
			cp.C1[i] = np
		}
		return cp
	}

	//  C1[0] coefficient 5
	ct1 := deepCopy(kemCT.Inner)
	ct1.C1[0].Coeffs[0][5] = (ct1.C1[0].Coeffs[0][5] + 1) % params.Q
	kemCT1 := &KEMCiphertext{Inner: ct1, Bytes: SerializeCiphertext(ct1)}

	//  C1[0] coefficient 6
	ct2 := deepCopy(kemCT.Inner)
	ct2.C1[0].Coeffs[0][6] = (ct2.C1[0].Coeffs[0][6] + 1) % params.Q
	kemCT2 := &KEMCiphertext{Inner: ct2, Bytes: SerializeCiphertext(ct2)}

	ss1 := kem.KEMDecaps(ek, dk, kemCT1)
	ss2 := kem.KEMDecaps(ek, dk, kemCT2)

	if ss1 == ss2 {
		t.Fatal("Two differently tampered ciphertexts produced the same rejection shared secret")
	}
}

//  KEM with different security parameter sets

func TestKEMWith128BitParams(t *testing.T) {
	testKEMWithParams(t, SecurityParameters128(), "128-bit")
}

func TestKEMWith192BitParams(t *testing.T) {
	testKEMWithParams(t, SecurityParameters192(), "192-bit")
}

func TestKEMWith256BitParams(t *testing.T) {
	testKEMWithParams(t, SecurityParameters256(), "256-bit")
}

func testKEMWithParams(t *testing.T, params Parameters, label string) {
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("[%s] scheme: %v", label, err)
	}
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	ek, dk, err := kem.KEMKeyGen()
	if err != nil {
		t.Fatalf("[%s] keygen: %v", label, err)
	}

	ssEnc, kemCT, err := kem.KEMEncaps(ek)
	if err != nil {
		t.Fatalf("[%s] encaps: %v", label, err)
	}

	ssDec := kem.KEMDecaps(ek, dk, kemCT)

	if ssEnc != ssDec {
		t.Fatalf("[%s] shared secret mismatch", label)
	}
	t.Logf("[%s] KEM round-trip OK  ss=%s", label, hex.EncodeToString(ssEnc[:8]))
}

//  Benchmarks

func BenchmarkKEMKeyGen(b *testing.B) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		kem.KEMKeyGen()
	}
}

func BenchmarkKEMEncaps(b *testing.B) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)
	ek, _, _ := kem.KEMKeyGen()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		kem.KEMEncaps(ek)
	}
}

func BenchmarkKEMDecaps(b *testing.B) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)
	ek, dk, _ := kem.KEMKeyGen()
	_, kemCT, _ := kem.KEMEncaps(ek)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		kem.KEMDecaps(ek, dk, kemCT)
	}
}

func BenchmarkDeterministicEncrypt(b *testing.B) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, _, _ := scheme.KeyGen()
	fo := NewFOTransform(scheme)
	msg := []byte("benchmark deterministic encrypt")
	seed := HashG(msg)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		fo.DeterministicEncrypt(pk, msg, seed)
	}
}

func BenchmarkSerializeCiphertext(b *testing.B) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	pk, _, _ := scheme.KeyGen()
	ct, _ := scheme.Encrypt(pk, []byte("serialisation benchmark"))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		SerializeCiphertext(ct)
	}
}
