package certs

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"hash"
)

// A key under a password, as PKCS #8 writes it (ENCRYPTED PRIVATE KEY): the
// standard library reads the key and not its wrapping. This reads the one
// wrapping current tools write, PBES2 with PBKDF2 and AES in CBC mode, which
// is what OpenSSL has made since version 1.1.

var (
	oidPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}

	prfs = map[string]func() hash.Hash{
		asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}.String():  sha1.New,
		asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}.String():  sha256.New,
		asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}.String(): sha512.New384,
		asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}.String(): sha512.New,
	}
	// The AES-CBC ciphers by their key's length in bytes.
	ciphers = map[string]int{
		asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}.String():  16,
		asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}.String(): 24,
		asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}.String(): 32,
	}
)

type algorithm struct {
	ID     asn1.ObjectIdentifier
	Params asn1.RawValue `asn1:"optional"`
}

type encryptedKey struct {
	Algorithm algorithm
	Data      []byte
}

type pbes2Params struct {
	Derivation algorithm
	Scheme     algorithm
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int       `asn1:"optional"`
	PRF        algorithm `asn1:"optional"`
}

// The most rounds a key's wrapping may ask for: far above what any tool
// writes, and low enough that an upload cannot keep the service busy.
const maxIterations = 10_000_000

var errWrapping = Problem("The private key's password protection is not supported. Export it as a PFX, or without a password.")

// decryptPKCS8 opens the wrapping and returns the key inside as PKCS #8. A
// wrong password shows as a key that does not parse, or as padding that is
// not right, and both are the same answer.
func decryptPKCS8(der []byte, password string) ([]byte, error) {
	wrong := Problem("Incorrect password for the private key.")
	var outer encryptedKey
	if rest, err := asn1.Unmarshal(der, &outer); err != nil || len(rest) != 0 {
		return nil, Problem("A private key in the file is damaged or incomplete.")
	}
	if !outer.Algorithm.ID.Equal(oidPBES2) {
		return nil, errWrapping
	}
	var params pbes2Params
	if _, err := asn1.Unmarshal(outer.Algorithm.Params.FullBytes, &params); err != nil || !params.Derivation.ID.Equal(oidPBKDF2) {
		return nil, errWrapping
	}
	var derive pbkdf2Params
	if _, err := asn1.Unmarshal(params.Derivation.Params.FullBytes, &derive); err != nil {
		return nil, errWrapping
	}
	prf := sha1.New // the default, where the file names none
	if len(derive.PRF.ID) > 0 {
		named, ok := prfs[derive.PRF.ID.String()]
		if !ok {
			return nil, errWrapping
		}
		prf = named
	}
	size, ok := ciphers[params.Scheme.ID.String()]
	var iv []byte
	if _, err := asn1.Unmarshal(params.Scheme.Params.FullBytes, &iv); !ok || err != nil || len(iv) != aes.BlockSize {
		return nil, errWrapping
	}
	if derive.Iterations < 1 || derive.Iterations > maxIterations || len(outer.Data) == 0 || len(outer.Data)%aes.BlockSize != 0 {
		return nil, errWrapping
	}
	key, err := pbkdf2.Key(prf, password, derive.Salt, derive.Iterations, size)
	if err != nil {
		return nil, errWrapping
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errWrapping
	}
	plain := make([]byte, len(outer.Data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, outer.Data)
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > aes.BlockSize || pad > len(plain) {
		return nil, wrong
	}
	for _, b := range plain[len(plain)-pad:] {
		if int(b) != pad {
			return nil, wrong
		}
	}
	return plain[:len(plain)-pad], nil
}
