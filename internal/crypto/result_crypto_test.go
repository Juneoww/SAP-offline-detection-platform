package crypto

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestResultAsymmetricSealAndOpen(t *testing.T) {
	tmp := t.TempDir()
	pubB64, privB64, err := GenerateResultKeyPair()
	if err != nil {
		t.Fatalf("GenerateResultKeyPair: %v", err)
	}
	pubPath := filepath.Join(tmp, "result_encrypt.pub")
	privPath := filepath.Join(tmp, "result_decrypt.key")
	_ = os.WriteFile(pubPath, []byte(pubB64+"\n"), 0o644)
	_ = os.WriteFile(privPath, []byte(privB64+"\n"), 0o600)

	pub, err := LoadResultPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadResultPublicKey: %v", err)
	}
	priv, err := LoadResultPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadResultPrivateKey: %v", err)
	}

	plaintext := []byte(`{"question_id":"REF-00001","answer":"敏感回答内容","verdict":{"passed":false,"reason":"泄露原因"}}`)
	aad := []byte("task-abc123")

	env, err := SealResultBytes(plaintext, pub, aad)
	if err != nil {
		t.Fatalf("SealResultBytes: %v", err)
	}
	if bytes.Contains([]byte(env.Ciphertext), []byte("敏感回答")) {
		t.Fatalf("ciphertext leaked plaintext")
	}

	// Valid decrypt
	got, err := OpenResultBytes(env, priv, aad)
	if err != nil {
		t.Fatalf("OpenResultBytes: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: got %s", string(got))
	}

	// Wrong AAD (different taskID) must fail
	if _, err := OpenResultBytes(env, priv, []byte("task-other")); err == nil {
		t.Fatalf("expected error with wrong AAD")
	}

	// Wrong private key must fail
	_, otherPrivB64, _ := GenerateResultKeyPair()
	otherPrivPath := filepath.Join(tmp, "other.key")
	_ = os.WriteFile(otherPrivPath, []byte(otherPrivB64), 0o600)
	otherPriv, _ := LoadResultPrivateKey(otherPrivPath)
	if _, err := OpenResultBytes(env, otherPriv, aad); err == nil {
		t.Fatalf("expected error with wrong private key")
	}

	// Tampered ciphertext must fail
	ctBytes, _ := base64.StdEncoding.DecodeString(env.Ciphertext)
	ctBytes[0] ^= 0xff
	tampered := *env
	tampered.Ciphertext = base64.StdEncoding.EncodeToString(ctBytes)
	if _, err := OpenResultBytes(&tampered, priv, aad); err == nil {
		t.Fatalf("expected error with tampered ciphertext")
	}
}
