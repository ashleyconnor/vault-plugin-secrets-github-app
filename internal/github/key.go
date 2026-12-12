package github

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"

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

func publicFingerprint(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}
