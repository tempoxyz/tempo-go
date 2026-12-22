package signer

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// SignatureTypeConfigurable prefixes an account configuration and its approvals.
const SignatureTypeConfigurable byte = 0x05

// ExtractEnvelopeAddress reads the claimed account from a typed signature.
// It does not verify signatures, configuration, quorum or key authorization.
// Never use this result as proof of identity. A bare 65-byte secp256k1
// signature has no embedded address; use RecoverEnvelope with its digest.
func ExtractEnvelopeAddress(envelope []byte) (common.Address, error) {
	if len(envelope) == secp256k1EnvelopeLength {
		return common.Address{}, fmt.Errorf("%w: secp256k1 requires a digest", ErrInvalidEnvelope)
	}
	address, err := extractEnvelopeAddress(envelope)
	if err != nil {
		return common.Address{}, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	return address, nil
}

func extractEnvelopeAddress(envelope []byte) (common.Address, error) {
	if len(envelope) < 2 {
		return common.Address{}, fmt.Errorf("signature envelope is too short")
	}
	data := envelope[1:]
	switch envelope[0] {
	case SignatureTypeP256:
		if len(data) != P256SignatureLength {
			return common.Address{}, fmt.Errorf("invalid P256 signature length %d", len(data))
		}
		return publicKeyAddress(data[64:128]), nil
	case SignatureTypeWebAuthn:
		if len(data) < 128 || len(data) > MaxWebAuthnSignatureLength {
			return common.Address{}, fmt.Errorf("invalid WebAuthn signature length %d", len(data))
		}
		return publicKeyAddress(data[len(data)-64:]), nil
	case SignatureTypeKeychainV1, SignatureTypeKeychainV2:
		if len(data) < common.AddressLength+2 {
			return common.Address{}, fmt.Errorf("keychain signature is too short")
		}
		inner := data[common.AddressLength:]
		switch {
		case len(inner) == 65:
		case inner[0] == SignatureTypeP256 || inner[0] == SignatureTypeWebAuthn:
			if _, err := extractEnvelopeAddress(inner); err != nil {
				return common.Address{}, err
			}
		case inner[0] == SignatureTypeConfigurable && envelope[0] == SignatureTypeKeychainV2:
			if _, err := extractEnvelopeAddress(inner); err != nil {
				return common.Address{}, err
			}
		default:
			return common.Address{}, fmt.Errorf("unsupported keychain inner signature")
		}
		user := common.BytesToAddress(data[:common.AddressLength])
		if user == (common.Address{}) {
			return common.Address{}, fmt.Errorf("keychain signature user account is zero")
		}
		return user, nil
	case SignatureTypeConfigurable:
		var fields []rlp.RawValue
		if err := rlp.DecodeBytes(data, &fields); err != nil || len(fields) != 3 {
			return common.Address{}, fmt.Errorf("invalid configurable account signature")
		}
		var account []byte
		if err := rlp.DecodeBytes(fields[0], &account); err != nil || len(account) != common.AddressLength {
			return common.Address{}, fmt.Errorf("invalid configurable account")
		}
		if kind, _, _, err := rlp.Split(fields[1]); err != nil || kind != rlp.List {
			return common.Address{}, fmt.Errorf("invalid account configuration")
		}
		var signatures [][]byte
		if err := rlp.DecodeBytes(fields[2], &signatures); err != nil || len(signatures) == 0 {
			return common.Address{}, fmt.Errorf("invalid configurable account signatures")
		}
		address := common.BytesToAddress(account)
		if address == (common.Address{}) {
			return common.Address{}, fmt.Errorf("configurable account is zero")
		}
		return address, nil
	default:
		return common.Address{}, fmt.Errorf("unsupported signature type 0x%02x", envelope[0])
	}
}

// publicKeyAddress returns the address of an uncompressed public key given
// as its 32-byte x and y coordinates.
func publicKeyAddress(xy []byte) common.Address {
	return common.BytesToAddress(crypto.Keccak256(xy)[12:])
}
