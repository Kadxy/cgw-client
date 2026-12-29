package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Kadxy/cgw-client/internal/fileio"
)

const (
	sealVersion   = 1
	sealSaltBytes = 16
	sealKeyBytes  = 32
	sealInfoPref  = "cgw-client-profile-seal-v1|"
	sealAADPref   = "cgw-profile-v1|"
)

type sealedEnvelope struct {
	Version int    `json:"v"`
	Salt    string `json:"salt"`
	Cipher  string `json:"cipher"`
}

// isSealedEnvelope reports whether raw is a JSON object carrying sealed envelope fields
// ("v", "salt", or "cipher") rather than an unsealed Mode 1 plaintext profile JSON.
func isSealedEnvelope(raw []byte) (bool, error) {
	obj, err := fileio.ParseJSONObject(raw)
	if err != nil {
		return false, err
	}
	return obj.Has("v") || obj.Has("salt") || obj.Has("cipher"), nil
}

func sealProfileBytes(plain []byte, keySeed, fileName string) ([]byte, error) {
	seed := strings.TrimSpace(keySeed)
	if seed == "" {
		return nil, fmt.Errorf("%w: empty host key seed", ErrSealDecrypt)
	}
	salt := make([]byte, sealSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("store: generate seal salt: %w", err)
	}

	key, err := deriveSealKey(seed, salt, fileName)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("store: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("store: init aes-gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("store: generate seal nonce: %w", err)
	}

	aad := sealAAD(fileName)
	ciphertext := gcm.Seal(nonce, nonce, plain, aad)
	env := sealedEnvelope{
		Version: sealVersion,
		Salt:    base64.RawURLEncoding.EncodeToString(salt),
		Cipher:  base64.RawURLEncoding.EncodeToString(ciphertext),
	}
	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("store: marshal sealed envelope: %w", err)
	}
	return append(encoded, '\n'), nil
}

func unsealProfileBytes(raw []byte, keySeed, fileName string) ([]byte, error) {
	seed := strings.TrimSpace(keySeed)
	if seed == "" {
		return nil, fmt.Errorf("%w: empty host key seed", ErrSealDecrypt)
	}

	var env sealedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: decode envelope: %w", ErrSealDecrypt, err)
	}
	if env.Version != sealVersion || env.Salt == "" || env.Cipher == "" {
		return nil, fmt.Errorf("%w: unsupported envelope version %d", ErrSealDecrypt, env.Version)
	}

	strictBase64 := base64.RawURLEncoding.Strict()
	salt, err := strictBase64.DecodeString(env.Salt)
	if err != nil || len(salt) != sealSaltBytes {
		return nil, fmt.Errorf("%w: invalid salt", ErrSealDecrypt)
	}
	payload, err := strictBase64.DecodeString(env.Cipher)
	if err != nil {
		return nil, fmt.Errorf("%w: decode cipher payload: %w", ErrSealDecrypt, err)
	}

	key, err := deriveSealKey(seed, salt, fileName)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("store: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("store: init aes-gcm: %w", err)
	}
	if len(payload) < gcm.NonceSize()+gcm.Overhead() {
		return nil, fmt.Errorf("%w: truncated cipher payload", ErrSealDecrypt)
	}

	nonce := payload[:gcm.NonceSize()]
	ciphertext := payload[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, sealAAD(fileName))
	if err != nil {
		return nil, fmt.Errorf("%w: authentication failed", ErrSealDecrypt)
	}
	return plain, nil
}

func deriveSealKey(keySeed string, salt []byte, fileName string) ([]byte, error) {
	info := sealInfoPref + strings.TrimSpace(fileName)
	key, err := hkdf.Key(sha256.New, []byte(keySeed), salt, info, sealKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("store: derive hkdf key: %w", err)
	}
	return key, nil
}

func sealAAD(fileName string) []byte {
	return []byte(sealAADPref + strings.TrimSpace(fileName))
}
