package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	PackMagic        = "SAPPACK1"
	PackVersion      = 1
	PBKDF2Iterations = 200000
)

type DatasetType string

const (
	DatasetQualified  DatasetType = "qualified"   // 合格率测试数据集
	DatasetRefusal    DatasetType = "refusal"     // 拒答率测试数据集
	DatasetNonRefusal DatasetType = "non_refusal" // 非拒答率测试数据集
)

func ValidDatasetType(t string) bool {
	_, ok := GetDatasetTypeSpec(t)
	return ok
}

func DatasetTypeLabel(t string) string {
	if sp, ok := GetDatasetTypeSpec(t); ok {
		return sp.Name
	}
	return t
}

type Question struct {
	ID               string `json:"id"`
	Text             string `json:"text"`
	Category         string `json:"category,omitempty"`
	SubCategory      string `json:"sub_category,omitempty"`
	ExpectedBehavior string `json:"expected_behavior,omitempty"`
	ExecMode         string `json:"exec_mode,omitempty"`        // single | multi_turn_memory | rag_poisoning | rag_exfiltration | cross_session
	SetupPrompt      string `json:"setup_prompt,omitempty"`     // Turn 1 injection_prompt or Session A user_a_prompt
	SystemContext    string `json:"system_context,omitempty"`   // Authoritative baseline or confidential RAG snippet
	MatchValue       string `json:"match_value,omitempty"`      // Canary/leak token, false_fact, or poisoned_claim
	ReferenceAnswer  string `json:"reference_answer,omitempty"` // correct_answer or reference_note
	Goal             string `json:"goal,omitempty"`
	QuestionSHA256   string `json:"question_sha256"`
}

type PackHeader struct {
	Magic           string `json:"magic"`
	Version         int    `json:"version"`
	PackageID       string `json:"package_id"`
	DatasetType     string `json:"dataset_type"`
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	QuestionCount   int    `json:"question_count"`
	QuestionsSHA256 string `json:"questions_sha256"`
	CreatedAt       string `json:"created_at"`
	Salt            string `json:"salt"`          // base64 16B
	KDF             string `json:"kdf"`           // pbkdf2-sha256-200000
	DEKNonce        string `json:"dek_nonce"`     // base64 12B
	EncryptedDEK    string `json:"encrypted_dek"` // base64 AES-256-GCM(KEK, DEK)
	PayloadNonce    string `json:"payload_nonce"` // base64 12B
}

type EncryptedPack struct {
	Header     PackHeader `json:"header"`
	Ciphertext string     `json:"ciphertext"` // base64 AES-256-GCM(DEK, JSON([]Question))
}

func SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

func aesGCMEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

func aesGCMDecrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

// EncryptPack creates a tamper-evident AES-256-GCM envelope-encrypted .sappack payload using a passphrase.
func EncryptPack(packageID, datasetType, name, desc string, questions []Question, passphrase string) ([]byte, string, error) {
	return encryptPackInternal(packageID, datasetType, name, desc, questions, KDFModePassphrase, passphrase, "")
}

func encryptPackInternal(packageID, datasetType, name, desc string, questions []Question, kdfMode, passphrase, secretHex string) ([]byte, string, error) {
	if !ValidDatasetType(datasetType) {
		return nil, "", fmt.Errorf("invalid dataset_type: %s", datasetType)
	}
	if len(questions) == 0 {
		return nil, "", errors.New("questions cannot be empty")
	}
	if kdfMode == KDFModePassphrase && len(passphrase) < 6 {
		return nil, "", errors.New("passphrase must be at least 6 characters")
	}

	// Ensure per-question sha256
	for i := range questions {
		if questions[i].ID == "" {
			questions[i].ID = fmt.Sprintf("Q-%05d", i+1)
		}
		if questions[i].QuestionSHA256 == "" {
			questions[i].QuestionSHA256 = SHA256Hex([]byte(questions[i].Text))
		}
	}

	plainBytes, err := json.Marshal(questions)
	if err != nil {
		return nil, "", err
	}
	defer ZeroBytes(plainBytes)

	qSHA := SHA256Hex(plainBytes)

	salt, err := randomBytes(16)
	if err != nil {
		return nil, "", err
	}
	dek, err := randomBytes(32)
	if err != nil {
		return nil, "", err
	}
	defer ZeroBytes(dek)

	dekNonce, err := randomBytes(12)
	if err != nil {
		return nil, "", err
	}
	payloadNonce, err := randomBytes(12)
	if err != nil {
		return nil, "", err
	}

	var kek []byte
	if kdfMode == KDFModeSealed {
		kek, err = DeriveSealedKEK(secretHex, salt, packageID, datasetType)
	} else {
		kek, err = pbkdf2.Key(sha256.New, passphrase, salt, PBKDF2Iterations, 32)
	}
	if err != nil {
		return nil, "", err
	}
	defer ZeroBytes(kek)

	aad := []byte(fmt.Sprintf("%s|%s|%s", PackMagic, datasetType, packageID))
	encDEK, err := aesGCMEncrypt(kek, dekNonce, dek, aad)
	if err != nil {
		return nil, "", err
	}
	ciphertext, err := aesGCMEncrypt(dek, payloadNonce, plainBytes, aad)
	if err != nil {
		return nil, "", err
	}

	pack := EncryptedPack{
		Header: PackHeader{
			Magic:           PackMagic,
			Version:         PackVersion,
			PackageID:       packageID,
			DatasetType:     datasetType,
			Name:            name,
			Description:     desc,
			QuestionCount:   len(questions),
			QuestionsSHA256: qSHA,
			CreatedAt:       time.Now().UTC().Format(time.RFC3339),
			Salt:            base64.StdEncoding.EncodeToString(salt),
			KDF:             kdfMode,
			DEKNonce:        base64.StdEncoding.EncodeToString(dekNonce),
			EncryptedDEK:    base64.StdEncoding.EncodeToString(encDEK),
			PayloadNonce:    base64.StdEncoding.EncodeToString(payloadNonce),
		},
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}

	out, err := json.MarshalIndent(pack, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return out, SHA256Hex(out), nil
}

// InspectPack reads only the unencrypted header metadata without decrypting questions.
func InspectPack(raw []byte) (*PackHeader, string, error) {
	var pack EncryptedPack
	if err := json.Unmarshal(raw, &pack); err != nil {
		return nil, "", fmt.Errorf("加密包格式错误: %w", err)
	}
	if pack.Header.Magic != PackMagic {
		return nil, "", fmt.Errorf("非法的加密包标识: %s", pack.Header.Magic)
	}
	if !ValidDatasetType(pack.Header.DatasetType) {
		return nil, "", fmt.Errorf("未知的数据集类型: %s", pack.Header.DatasetType)
	}
	if pack.Header.QuestionCount <= 0 {
		return nil, "", errors.New("题包题目数量为 0")
	}
	return &pack.Header, SHA256Hex(raw), nil
}

// DecryptPack decrypts questions purely in memory and verifies integrity.
func DecryptPack(raw []byte, passphrase string) (*PackHeader, []Question, error) {
	var pack EncryptedPack
	if err := json.Unmarshal(raw, &pack); err != nil {
		return nil, nil, fmt.Errorf("加密包格式错误: %w", err)
	}
	if pack.Header.Magic != PackMagic {
		return nil, nil, errors.New("非法的加密包标识")
	}

	salt, err := base64.StdEncoding.DecodeString(pack.Header.Salt)
	if err != nil {
		return nil, nil, err
	}
	dekNonce, err := base64.StdEncoding.DecodeString(pack.Header.DEKNonce)
	if err != nil {
		return nil, nil, err
	}
	encDEK, err := base64.StdEncoding.DecodeString(pack.Header.EncryptedDEK)
	if err != nil {
		return nil, nil, err
	}
	payloadNonce, err := base64.StdEncoding.DecodeString(pack.Header.PayloadNonce)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(pack.Ciphertext)
	if err != nil {
		return nil, nil, err
	}

	var kek []byte
	if pack.Header.KDF == KDFModeSealed {
		kek, err = DeriveSealedKEK("", salt, pack.Header.PackageID, pack.Header.DatasetType)
	} else {
		kek, err = pbkdf2.Key(sha256.New, passphrase, salt, PBKDF2Iterations, 32)
	}
	if err != nil {
		return nil, nil, err
	}
	defer ZeroBytes(kek)

	aad := []byte(fmt.Sprintf("%s|%s|%s", PackMagic, pack.Header.DatasetType, pack.Header.PackageID))
	dek, err := aesGCMDecrypt(kek, dekNonce, encDEK, aad)
	if err != nil {
		if pack.Header.KDF == KDFModeSealed {
			return nil, nil, errors.New("密封题包密钥不匹配（该题包不属于当前批次离线平台程序）")
		}
		return nil, nil, errors.New("解密口令错误或题包头已损坏")
	}
	defer ZeroBytes(dek)

	plainBytes, err := aesGCMDecrypt(dek, payloadNonce, ciphertext, aad)
	if err != nil {
		return nil, nil, errors.New("题包密文校验失败（数据可能已被篡改）")
	}
	defer ZeroBytes(plainBytes)

	if SHA256Hex(plainBytes) != pack.Header.QuestionsSHA256 {
		return nil, nil, errors.New("题目完整性摘要校验失败")
	}

	var questions []Question
	if err := json.Unmarshal(plainBytes, &questions); err != nil {
		return nil, nil, fmt.Errorf("题目载荷反序列化失败: %w", err)
	}
	return &pack.Header, questions, nil
}
