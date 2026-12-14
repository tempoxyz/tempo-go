package signer

import (
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

func TestExtractEnvelopeAddress(t *testing.T) {
	user := common.HexToAddress("0x1234")
	account := common.HexToAddress("0x5678")
	config, err := rlp.EncodeToBytes([]any{account, []any{}, [][]byte{make([]byte, 65)}})
	if err != nil {
		t.Fatal(err)
	}
	configurable := append([]byte{5}, config...)
	wrap := func(tag byte, inner []byte) []byte { return append(append([]byte{tag}, user.Bytes()...), inner...) }
	xy := make([]byte, 64)
	xy[0] = 7
	key := common.BytesToAddress(crypto.Keccak256(xy)[12:])
	p256 := append(append(append([]byte{1}, make([]byte, 64)...), xy...), 0)
	web := append(append([]byte{2}, make([]byte, 110)...), xy...)
	for _, tt := range []struct {
		raw  []byte
		want common.Address
	}{
		{p256, key}, {web, key}, {configurable, account}, {wrap(3, p256), user}, {wrap(4, configurable), user}, {wrap(4, make([]byte, 65)), user},
	} {
		got, err := ExtractEnvelopeAddress(tt.raw)
		if err != nil || got != tt.want {
			t.Fatalf("type %d: %v %v", tt.raw[0], got, err)
		}
	}
	for _, bad := range [][]byte{nil, {1}, {2}, {5}, make([]byte, 65), wrap(3, configurable), wrap(4, wrap(4, p256)), append(configurable, 0), append([]byte{4}, make([]byte, 85)...)} {
		if _, err := ExtractEnvelopeAddress(bad); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("expected invalid envelope, got %v", err)
		}
	}
}
