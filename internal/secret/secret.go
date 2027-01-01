// SPDX-License-Identifier: AGPL-3.0-only

// Package secret mã hóa thông tin đăng nhập kho git trước khi lưu.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type Box struct{ aead cipher.AEAD }

func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, errors.New("khóa phải dài 32 byte")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead}, nil
}

// Load lấy khóa từ value (base64); nếu trống thì đọc file, chưa có thì tạo.
func Load(value, file string) (*Box, error) {
	if value == "" {
		data, err := os.ReadFile(file)
		if errors.Is(err, fs.ErrNotExist) {
			key := make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				return nil, err
			}
			data = []byte(base64.StdEncoding.EncodeToString(key))
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				return nil, err
			}
			if err := os.WriteFile(file, data, 0o600); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		}
		value = string(data)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return nil, errors.New("khóa không phải base64")
	}
	return New(key)
}

// Seal gắn bản mã với context, để không chép được sang bản ghi khác.
func (b *Box) Seal(plain, context string) []byte {
	return b.aead.Seal(nil, nil, []byte(plain), []byte(context))
}

func (b *Box) Open(sealed []byte, context string) (string, error) {
	plain, err := b.aead.Open(nil, nil, sealed, []byte(context))
	return string(plain), err
}
