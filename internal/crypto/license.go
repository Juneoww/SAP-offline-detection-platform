package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

type LicensePayload struct {
	LicenseID          string `json:"license_id"`
	IssuedAt           string `json:"issued_at"`
	ExpiresAt          string `json:"expires_at"`
	MachineFingerprint string `json:"machine_fingerprint"` // exact SAP-FP-XXXX or "*"
	DatasetSHA256      string `json:"dataset_sha256"`
	DatasetType        string `json:"dataset_type"`
	MaxRuns            int    `json:"max_runs"` // 0 means unlimited
	Note               string `json:"note,omitempty"`
}

type SignedLicense struct {
	Payload   LicensePayload `json:"payload"`
	Signature string         `json:"signature"` // base64 Ed25519 signature over canonical payload JSON
}

func GenerateIssuerKeyPair() (pubB64, privB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv), nil
}

func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length: %d", len(b))
	}
	return ed25519.PublicKey(b), nil
}

func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key length: %d", len(b))
	}
	return ed25519.PrivateKey(b), nil
}

func SignLicense(payload LicensePayload, priv ed25519.PrivateKey) (*SignedLicense, error) {
	canonical, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, canonical)
	return &SignedLicense{
		Payload:   payload,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

func VerifyLicense(raw []byte, pub ed25519.PublicKey, currentFP, datasetSHA256, datasetType string) (*SignedLicense, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("未配置有效的签发公钥，无法校验离线 License")
	}
	var lic SignedLicense
	if err := json.Unmarshal(raw, &lic); err != nil {
		return nil, fmt.Errorf("License 格式解析失败: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(lic.Signature)
	if err != nil {
		return nil, fmt.Errorf("License 签名解码失败: %w", err)
	}
	canonical, err := json.Marshal(lic.Payload)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, canonical, sig) {
		return nil, errors.New("License 数字签名验证失败（可能被篡改或非官方签发）")
	}

	// Expiry check
	exp, err := time.Parse(time.RFC3339, lic.Payload.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("License 有效期格式错误: %w", err)
	}
	if time.Now().After(exp) {
		return nil, fmt.Errorf("License 已于 %s 过期", exp.Format("2006-01-02 15:04:05"))
	}

	// Machine fingerprint check
	if lic.Payload.MachineFingerprint != "*" && !strings.EqualFold(lic.Payload.MachineFingerprint, currentFP) {
		return nil, fmt.Errorf("机器指纹不匹配：License 绑定 %s，当前机器为 %s", lic.Payload.MachineFingerprint, currentFP)
	}

	// Dataset SHA256 binding check
	if lic.Payload.DatasetSHA256 != "" && !strings.EqualFold(lic.Payload.DatasetSHA256, datasetSHA256) {
		return nil, errors.New("数据集哈希与 License 绑定值不一致（题包不匹配）")
	}

	// Dataset type check
	if lic.Payload.DatasetType != "" && lic.Payload.DatasetType != datasetType {
		return nil, fmt.Errorf("数据集类型不匹配：License 授权 %s，上传类型为 %s", lic.Payload.DatasetType, datasetType)
	}

	return &lic, nil
}
