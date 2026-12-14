package transaction

import (
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/tempoxyz/tempo-go/pkg/signer"
)

// Tx represents a Tempo Transaction
type Tx struct {
	// Core transaction fields
	ChainID              *big.Int       `json:"chainId"`
	MaxPriorityFeePerGas *big.Int       `json:"maxPriorityFeePerGas"`
	MaxFeePerGas         *big.Int       `json:"maxFeePerGas"`
	Gas                  uint64         `json:"gas"`
	Calls                []Call         `json:"calls"`
	AccessList           AccessList     `json:"accessList"`
	NonceKey             *big.Int       `json:"nonceKey"`    // uint256 nonce key: 2D sequence key, or ExpiringNonceKey for expiring nonces
	Nonce                uint64         `json:"nonce"`       // Current value of the sequence key
	ValidBefore          uint64         `json:"validBefore"` // Optional expiration timestamp
	ValidAfter           uint64         `json:"validAfter"`  // Optional activation timestamp
	FeeToken             common.Address `json:"feeToken"`    // Stablecoin address for fees (e.g., pathUSD)

	// KeyAuthorization holds the decoded RLP keyAuthorization tuple for access key
	// transactions. Preserved as-is for re-serialization. Nil when not present.
	KeyAuthorization []interface{} `json:"keyAuthorization,omitempty"`

	// Signatures
	Signature         *signer.SignatureEnvelope `json:"signature"`         // Sender signature
	FeePayerSignature *signer.Signature         `json:"feePayerSignature"` // Fee payer signature (nil if not signed)

	// AwaitingFeePayer indicates the transaction was marked for fee payer sponsorship.
	// When true, serialization uses 0x00 marker
	// This is set when deserializing a transaction with feePayerSignature=null marker.
	AwaitingFeePayer bool `json:"-"`

	From common.Address `json:"from,omitempty"` // Sender address (recovered from signature)
}

// Call represents a single call within a TempoTransaction.
// Transactions can batch multiple calls together.
type Call struct {
	To    *common.Address `json:"to"`    // Target address (nil for contract creation)
	Value *big.Int        `json:"value"` // Amount to send in wei
	Data  []byte          `json:"data"`  // Call data
}

// AccessList is an EIP-2930 access list.
type AccessList []AccessTuple

// AccessTuple represents a single entry in an access list.
type AccessTuple struct {
	Address     common.Address `json:"address"`
	StorageKeys []common.Hash  `json:"storageKeys"`
}

// Constants
const (
	// SignatureTypeSecp256k1 is the signature type for standard ECDSA signatures
	SignatureTypeSecp256k1 = "secp256k1"

	// SignatureTypeP256 is the signature type for P256 signatures
	SignatureTypeP256 = "p256"

	// SignatureTypeWebAuthn is the signature type for WebAuthn signatures
	SignatureTypeWebAuthn = "webauthn"

	// ChainIdMainnet is the chain ID for Tempo mainnet.
	ChainIdMainnet = 4217

	// ChainIdModerato is the chain ID for the Tempo Moderato testnet.
	ChainIdModerato = 42431

	// ChainIdDevnet is the chain ID for the Tempo devnet.
	ChainIdDevnet = 31318

	// RpcUrlMainnet is the RPC URL for Tempo mainnet.
	RpcUrlMainnet = "https://rpc.tempo.xyz"

	// RpcUrlModerato is the RPC URL for the Tempo Moderato testnet.
	RpcUrlModerato = "https://rpc.moderato.tempo.xyz"

	// DefaultNonceKey is the standard nonce key for sequential transactions.
	DefaultNonceKey = 0
)

// Common Tempo contract addresses.
var (
	// AlphaUSDAddress is the address of the AlphaUSD test stablecoin.
	// Testnet examples use PathUSDAddress instead.
	AlphaUSDAddress = common.HexToAddress("0x20c0000000000000000000000000000000000001")

	// NonceManagerAddress is the address of the Tempo Nonce Manager contract.
	// Used for querying nonces in the 2D nonce system.
	NonceManagerAddress = common.HexToAddress("0x4e4F4E4345000000000000000000000000000000")
)

// New creates a new TempoTransaction with defaults for Tempo mainnet.
func New() *Tx {
	return &Tx{
		ChainID:              big.NewInt(ChainIdMainnet),
		MaxPriorityFeePerGas: big.NewInt(0),
		MaxFeePerGas:         big.NewInt(0),
		NonceKey:             big.NewInt(0),
	}
}

// NewDefault creates a new transaction with default values for the given chain ID.
func NewDefault(chainID int64) *Tx {
	tx := New()
	tx.ChainID = big.NewInt(chainID)
	tx.NonceKey = big.NewInt(DefaultNonceKey)
	return tx
}

// expiringNonceKey is 2^256 - 1, the nonce key that marks an expiring nonce transaction.
var expiringNonceKey = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))

// ExpiringNonceKey returns a copy of the nonce key that marks an expiring nonce
// transaction (TIP-1009): 2^256 - 1. Expiring nonce transactions use
// validBefore for replay protection instead of sequential nonce state.
func ExpiringNonceKey() *big.Int {
	return new(big.Int).Set(expiringNonceKey)
}

// IsExpiringNonce reports whether the transaction uses the expiring nonce key.
func (tx *Tx) IsExpiringNonce() bool {
	return tx.NonceKey != nil && tx.NonceKey.Cmp(expiringNonceKey) == 0
}

// HasFeePayerSignature returns true if the transaction has a fee payer signature.
func (tx *Tx) HasFeePayerSignature() bool {
	return tx.FeePayerSignature != nil
}

// IsExpired checks if the transaction has expired based on validBefore.
func (tx *Tx) IsExpired(currentTime uint64) bool {
	return tx.ValidBefore > 0 && currentTime >= tx.ValidBefore
}

// IsActive checks if the transaction is active based on validAfter.
func (tx *Tx) IsActive(currentTime uint64) bool {
	return tx.ValidAfter == 0 || currentTime >= tx.ValidAfter
}

// String returns a human-readable representation of the transaction.
// Implements the fmt.Stringer interface for better debugging output.
func (tx *Tx) String() string {
	fromAddr := "not recovered"
	if tx.From != (common.Address{}) {
		fromAddr = tx.From.Hex()
	}

	hasSig := "no"
	if tx.Signature != nil {
		hasSig = "yes"
	}

	hasFeePayerSig := "no"
	if tx.FeePayerSignature != nil {
		hasFeePayerSig = "yes"
	}

	return fmt.Sprintf("Transaction{ChainID: %s, Gas: %d, Calls: %d, From: %s, Signed: %s, FeePayerSigned: %s}",
		tx.ChainID, tx.Gas, len(tx.Calls), fromAddr, hasSig, hasFeePayerSig)
}

// Validate checks if the transaction is valid before signing/serializing.
// Returns an error if any required fields are missing or invalid.
func (tx *Tx) Validate() error {
	if tx.ChainID == nil || tx.ChainID.Sign() == 0 {
		return fmt.Errorf("%w: chain ID must be set", ErrInvalidTransaction)
	}

	if tx.MaxFeePerGas == nil {
		return fmt.Errorf("%w: max fee per gas must be set", ErrInvalidTransaction)
	}

	if tx.MaxPriorityFeePerGas == nil {
		return fmt.Errorf("%w: max priority fee per gas must be set", ErrInvalidTransaction)
	}

	// As in ox and pytempo, the check applies once a max fee is set.
	if tx.MaxFeePerGas.Sign() > 0 && tx.MaxPriorityFeePerGas.Cmp(tx.MaxFeePerGas) > 0 {
		return fmt.Errorf("%w: max priority fee per gas (%s) must not exceed max fee per gas (%s)",
			ErrInvalidTransaction, tx.MaxPriorityFeePerGas, tx.MaxFeePerGas)
	}

	if tx.Gas == 0 {
		return fmt.Errorf("%w: gas must be greater than 0", ErrInvalidTransaction)
	}

	if len(tx.Calls) == 0 {
		return fmt.Errorf("%w: transaction must have at least one call", ErrInvalidTransaction)
	}

	// Validate each call
	for i, call := range tx.Calls {
		if call.Value == nil {
			return fmt.Errorf("%w: call %d has nil value", ErrInvalidTransaction, i)
		}
	}

	if tx.NonceKey == nil {
		return fmt.Errorf("%w: nonce key must be set", ErrInvalidTransaction)
	}

	if tx.IsExpiringNonce() && tx.ValidBefore == 0 {
		return fmt.Errorf("%w: expiring nonce transaction must set validBefore", ErrInvalidTransaction)
	}

	// Zero means unset. When both are set the window must be non-empty, as the node
	// requires (valid_before must be greater than valid_after).
	if tx.ValidBefore != 0 && tx.ValidAfter != 0 && tx.ValidBefore <= tx.ValidAfter {
		return fmt.Errorf("%w: validBefore (%d) must be greater than validAfter (%d)",
			ErrInvalidTransaction, tx.ValidBefore, tx.ValidAfter)
	}

	return nil
}

// Hash computes the hash of a fully signed transaction.
// This returns the transaction hash that would appear on-chain: keccak256 of the
// serialized bytes, with secp256k1 recovery ids encoded as 27/28 as the node does.
// The transaction must be signed before calling this method.
func (tx *Tx) Hash() (common.Hash, error) {
	if tx.Signature == nil {
		return common.Hash{}, ErrNoSignature
	}

	serialized, err := Serialize(tx, nil)
	if err != nil {
		return common.Hash{}, fmt.Errorf("failed to serialize: %w", err)
	}

	return ComputeHash(serialized)
}

// Clone creates a deep copy of the transaction.
// This is useful when you want to create variations of a transaction without
// modifying the original. Note that signatures are intentionally NOT copied
// since they are tied to specific transaction state.
//
// Example usage:
//
//	template := transaction.NewDefault(transaction.ChainIdMainnet) // or omit for mainnet
//	template.SetGas(100000)
//
//	// Create variations for different recipients
//	tx1 := template.Clone()
//	tx1.Calls = []transaction.Call{{To: &recipient1, Value: amount1}}
//
//	tx2 := template.Clone()
//	tx2.Calls = []transaction.Call{{To: &recipient2, Value: amount2}}
func (tx *Tx) Clone() *Tx {
	clone := &Tx{
		ChainID:              copyBigInt(tx.ChainID),
		MaxPriorityFeePerGas: copyBigInt(tx.MaxPriorityFeePerGas),
		MaxFeePerGas:         copyBigInt(tx.MaxFeePerGas),
		Gas:                  tx.Gas,
		NonceKey:             copyBigInt(tx.NonceKey),
		Nonce:                tx.Nonce,
		ValidBefore:          tx.ValidBefore,
		ValidAfter:           tx.ValidAfter,
		FeeToken:             tx.FeeToken,
		AwaitingFeePayer:     tx.AwaitingFeePayer,
		From:                 tx.From,
	}

	// Deep copy calls
	clone.Calls = make([]Call, len(tx.Calls))
	for i, call := range tx.Calls {
		clone.Calls[i] = Call{
			Value: copyBigInt(call.Value),
			Data:  append([]byte{}, call.Data...),
		}
		if call.To != nil {
			toAddr := *call.To
			clone.Calls[i].To = &toAddr
		}
	}

	// Deep copy access list
	clone.AccessList = make(AccessList, len(tx.AccessList))
	for i, entry := range tx.AccessList {
		clone.AccessList[i] = AccessTuple{
			Address:     entry.Address,
			StorageKeys: append([]common.Hash{}, entry.StorageKeys...),
		}
	}

	// Deep copy keyAuthorization
	if tx.KeyAuthorization != nil {
		clone.KeyAuthorization = cloneRLPList(tx.KeyAuthorization)
	}

	// Note: We intentionally don't copy signatures as they're tied to specific transaction state
	// Signature and FeePayerSignature remain nil in the clone

	return clone
}

func copyBigInt(n *big.Int) *big.Int {
	if n == nil {
		return nil
	}
	return new(big.Int).Set(n)
}

// cloneRLPList recursively deep-copies RLP-like structures ([]interface{} and []byte).
func cloneRLPList(list []interface{}) []interface{} {
	clone := make([]interface{}, len(list))
	for i, v := range list {
		clone[i] = cloneRLPValue(v)
	}
	return clone
}

// cloneRLPValue recursively deep-copies nested RLP values.
func cloneRLPValue(value interface{}) interface{} {
	switch v := value.(type) {
	case []byte:
		cloned := make([]byte, len(v))
		copy(cloned, v)
		return cloned
	case []interface{}:
		return cloneRLPList(v)
	default:
		return v
	}
}
