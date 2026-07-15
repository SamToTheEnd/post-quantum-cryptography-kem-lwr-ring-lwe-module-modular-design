// Copyright 2026 Samuel Mathews
// SPDX-License-Identifier: Apache-2.0


package main

import "crypto/rand"

// IND-CCA Key Encapsulation Mechanism with the FO transform

// Public interface:
//   KEMKeyGen()       --> (ek, dk, err)
//   KEMEncaps(ek)     --> (ss, ct, err)
//   KEMDecaps(dk, ct) --> (ss, err)

// The shared secret ss is SharedSecretSize (32) bytes.  The encapsulation
// ciphertext ct is the raw PKE ciphertext produced by the FO-derandomised
// encryption.

//     Encaps picks a uniform random message m, derives coins from G(m),
//     encrypts m deterministically, and outputs ss = H(ct).

//     Decaps decrypts ct to recover m'.  It recomputes ct' using G(m') and
//     checks ct == ct' in constant time.  On match it returns H(ct);

//     on mismatch it returns K(dk, ct), an unlearnable pseudorandom value.
//     An adversary that cannot distinguish the two branches cannot tell

type KEMEncapsulationKey struct {
	PKE *PublicKey
}

// KEMDecapsulationKey is the secret half.  It bundles the PKE secret key
// together with its serialised form (used by HashK for implicit rejection)
// so that we only pay the serialisation cost once, at key-generation time.
type KEMDecapsulationKey struct {
	PKE     *SecretKey
	SKBytes []byte // SerializeSecretKey(PKE), cached at generation
}

// KEMCiphertext is the encapsulation ciphertext.  Semantically it is the PKE
// ciphertext; we keep it as a distinct type so that callers do not accidentally
// pass a raw PKE ciphertext into Decaps (or vice-versa) without intending to.
type KEMCiphertext struct {
	Inner *Ciphertext
	Bytes []byte // SerializeCiphertext(Inner), cached at encapsulation
}

// KEM wraps an FOTransform and exposes the three KEM operations.
type KEM struct {
	fo *FOTransform
}

// NewKEM constructs a KEM from an already-created FOTransform.
func NewKEM(fo *FOTransform) *KEM {
	return &KEM{fo: fo}
}

// KEMKeyGen – generate an encapsulation / decapsulation keypair

// KEMKeyGen generates a fresh KEM keypair by delegating to the underlying
// PKE KeyGen.  The decapsulation key caches the serialised secret key for
// use in the implicit-rejection hash.

func (kem *KEM) KEMKeyGen() (*KEMEncapsulationKey, *KEMDecapsulationKey, error) {
	pk, sk, err := kem.fo.GetPKE().KeyGen()
	if err != nil {
		return nil, nil, err
	}

	ek := &KEMEncapsulationKey{PKE: pk}
	dk := &KEMDecapsulationKey{
		PKE:     sk,
		SKBytes: SerializeSecretKey(sk),
	}
	return ek, dk, nil
}

// KEMEncaps:

// KEMEncaps generates a uniformly random 32-byte message m, encrypts it
// deterministically using the FO transform, and derives the shared secret
// from the resulting ciphertext.
//
//	m  <-- random(32 bytes)
//	seed = G(m)
//	ct = DeterministicEncrypt(ek, m, seed)
//	ss = H(serialise(ct))
//	return ss, ct

func (kem *KEM) KEMEncaps(ek *KEMEncapsulationKey) ([SharedSecretSize]byte, *KEMCiphertext, error) {
	//  Sample uniform random message
	m := make([]byte, SharedSecretSize)
	if _, err := rand.Read(m); err != nil {
		return [SharedSecretSize]byte{}, nil, err
	}

	//  Derive deterministic coins
	seed := HashG(m)

	// Deterministic encryption
	ct, err := kem.fo.DeterministicEncrypt(ek.PKE, m, seed)
	if err != nil {
		return [SharedSecretSize]byte{}, nil, err
	}

	// Serialise ciphertext
	ctBytes := SerializeCiphertext(ct)

	//  Derive shared secret
	ss := HashH(ctBytes)

	kemCT := &KEMCiphertext{Inner: ct, Bytes: ctBytes}
	return ss, kemCT, nil
}

// KEMDecaps – decapsulate a shared secret

//	m'   = PKE.Decrypt(dk, ct)
//	seed'= G(m')
//	ct'  = DeterministicEncrypt(ek_from_dk, m', seed')    re-encrypt
//	if ct == ct':   return H(serialise(ct))               accept
//	else:           return K(serialise(dk), serialise(ct))  implicit rejection

// Logic Flow:
// 1. Recover the plaintext m' via PKE Decryption.
// 2. Re-encrypt m' using the deterministic seed G(m') to get ct'.
// 3. Compare the original ct with the re-encrypted ct' in constant time.
// 4. If they match, return H(ct).
// 5. If they mismatch, return K(sk, ct).

func (kem *KEM) KEMDecaps(ek *KEMEncapsulationKey, dk *KEMDecapsulationKey, kemCT *KEMCiphertext) [SharedSecretSize]byte {
	ct := kemCT.Inner

	// 1. Decrypt
	mPrime, err := kem.fo.GetPKE().Decrypt(dk.PKE, ct)
	if err != nil {
		// Decryption error --> implicit rejection
		return HashK(dk.SKBytes, kemCT.Bytes)
	}

	// 2. Re derive coins and re encrypt
	seedPrime := HashG(mPrime)
	ctPrime, err := kem.fo.DeterministicEncrypt(ek.PKE, mPrime, seedPrime)
	if err != nil {
		return HashK(dk.SKBytes, kemCT.Bytes)
	}

	//  Constant time comparison
	if CiphertextEqual(ct, ctPrime) {
		// Accept shared secret = H(ct)
		return HashH(kemCT.Bytes)
	}

	//  Implicit rejection: shared secret = K(sk, ct)
	return HashK(dk.SKBytes, kemCT.Bytes)
}
