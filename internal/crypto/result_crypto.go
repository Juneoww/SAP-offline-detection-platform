package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

const ResultEncAlg = "X25519-SHA256-AES256GCM"

type SealedResultEnvelope struct {
	Version      int    `json:"v"`
	Alg          string `json:"alg"`
	EphemeralPub string `json:"epk"`
	Nonce        string `json:"nonce"`
	Ciphertext   string `json:"ct"`
}

type EncryptedResultsFile struct {
	Version            int                    `json:"version"`
	Alg                string                 `json:"alg"`
	TaskID             string                 `json:"task_id"`
	MachineFingerprint string                 `json:"machine_fingerprint"`
	RecordsCount       int                    `json:"records_count"`
	Records            []SealedResultEnvelope `json:"records"`
}

// GenerateResultKeyPair creates an X25519 keypair for asymmetric result encryption.
// Public key is distributed to tested-party packages (encrypt-only);
// Private key stays strictly with the evaluator (decrypt).
func GenerateResultKeyPair() (pubB64, privB64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	pub := priv.PublicKey()
	return base64.StdEncoding.EncodeToString(pub.Bytes()),
		base64.StdEncoding.EncodeToString(priv.Bytes()),
		nil
}

func LoadResultPublicKey(path string) (*ecdh.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode result public key: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}
	return pub, nil
}

func LoadResultPrivateKey(path string) (*ecdh.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode result private key: %w", err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 private key: %w", err)
	}
	return priv, nil
}

func deriveResultAESKey(sharedSecret, ephPubBytes []byte) []byte {
	h := sha256.New()
	h.Write([]byte("SAP-RESULT-V1|"))
	h.Write(sharedSecret)
	h.Write(ephPubBytes)
	return h.Sum(nil)
}

// SealResultBytes encrypts plaintext using the evaluator's X25519 public key.
// The caller (tested party) cannot decrypt the output without the evaluator's private key.
func SealResultBytes(plaintext []byte, recipientPub *ecdh.PublicKey, aad []byte) (*SealedResultEnvelope, error) {
	if recipientPub == nil {
		return nil, errors.New("result encryption public key is nil")
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ephPubBytes := ephPriv.PublicKey().Bytes()

	shared, err := ephPriv.ECDH(recipientPub)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(shared)

	aesKey := deriveResultAESKey(shared, ephPubBytes)
	defer ZeroBytes(aesKey)

	nonce, err := randomBytes(12)
	if err != nil {
		return nil, err
	}
	ct, err := aesGCMEncrypt(aesKey, nonce, plaintext, aad)
	if err != nil {
		return nil, err
	}

	return &SealedResultEnvelope{
		Version:      1,
		Alg:          ResultEncAlg,
		EphemeralPub: base64.StdEncoding.EncodeToString(ephPubBytes),
		Nonce:        base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:   base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// OpenResultBytes decrypts a SealedResultEnvelope using the evaluator's X25519 private key.
func OpenResultBytes(env *SealedResultEnvelope, recipientPriv *ecdh.PrivateKey, aad []byte) ([]byte, error) {
	if env == nil {
		return nil, errors.New("nil envelope")
	}
	if recipientPriv == nil {
		return nil, errors.New("result decryption private key is nil")
	}
	if env.Alg != ResultEncAlg {
		return nil, fmt.Errorf("unsupported result encryption algorithm: %s", env.Alg)
	}
	ephPubBytes, err := base64.StdEncoding.DecodeString(env.EphemeralPub)
	if err != nil {
		return nil, fmt.Errorf("decode epk: %w", err)
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, fmt.Errorf("parse epk: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	shared, err := recipientPriv.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(shared)

	aesKey := deriveResultAESKey(shared, ephPubBytes)
	defer ZeroBytes(aesKey)

	plain, err := aesGCMDecrypt(aesKey, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("结果密文解密失败（私钥不匹配、任务ID不符或数据已被篡改）")
	}
	return plain, nil
}
