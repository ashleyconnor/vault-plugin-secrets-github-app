package github

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"

	"github.com/golang-jwt/jwt/v5"
)

// KeyFingerprint returns the SHA-256 fingerprint GitHub shows next to each key
// in the App settings: base64(sha256(DER public key)). It lets an operator
// confirm which key is loaded without ever reading the key back.
func KeyFingerprint(privateKeyPEM string) (string, error) {
	key, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(privateKeyPEM))
	if err != nil {
		return "", err
	}
	return publicFingerprint(&key.PublicKey)
}

// KeyID is a short, path-safe name for a key: the first 16 hex digits of the
// same digest KeyFingerprint encodes.
func KeyID(privateKeyPEM string) (string, error) {
	key, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(privateKeyPEM))
	if err != nil {
		return "", err
	}
	sum, err := publicDigest(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:8]), nil
}

func publicFingerprint(pub *rsa.PublicKey) (string, error) {
	sum, err := publicDigest(pub)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

func publicDigest(pub *rsa.PublicKey) ([sha256.Size]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(der), nil
}
