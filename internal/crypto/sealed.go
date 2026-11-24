package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// buildSecretHex is injected at build time via:
//   -ldflags "-X sap-eval-platform/internal/crypto.buildSecretHex=<64-hex>"
// Each delivery batch gets a unique random 256-bit key shared ONLY between
// the batch's encrypted .sappack files and the batch's compiled binaries.
// The tested party never receives or types any passphrase.
var buildSecretHex = "4a7f2c91e8b305d6f1a294c87e3b6d0591c4e82a6f7b3d10c5e9a4827b6d1f30"

const (
	KDFModePassphrase = "pbkdf2-sha256-200000"
	KDFModeSealed     = "sap-sealed-hkdf-v1"
)

func DeriveSealedKEK(secretHex string, salt []byte, packageID, datasetType string) ([]byte, error) {
	if secretHex == "" {
		secretHex = buildSecretHex
	}
	master, err := hex.DecodeString(secretHex)
	if err != nil || len(master) < 16 {
		return nil, errors.New("invalid batch secret key")
	}
	defer ZeroBytes(master)

	mac := hmac.New(sha256.New, master)
	mac.Write([]byte("SAP-SEALED-V1|"))
	mac.Write(salt)
	mac.Write([]byte("|"))
	mac.Write([]byte(datasetType))
	mac.Write([]byte("|"))
	mac.Write([]byte(packageID))
	return mac.Sum(nil), nil
}

func BuildSecretHex() string {
	return buildSecretHex
}

func IsSealedPack(hdr *PackHeader) bool {
	return hdr != nil && hdr.KDF == KDFModeSealed
}

// EncryptPackSealed encrypts questions using the batch secret key (no passphrase needed by tested party).
func EncryptPackSealed(packageID, datasetType, name, desc string, questions []Question, secretHex string) ([]byte, string, error) {
	return encryptPackInternal(packageID, datasetType, name, desc, questions, KDFModeSealed, "", secretHex)
}

func ValidateSecretHex(secretHex string) error {
	b, err := hex.DecodeString(secretHex)
	if err != nil || len(b) != 32 {
		return fmt.Errorf("batch secret must be 64 hex chars (32 bytes)")
	}
	return nil
}
