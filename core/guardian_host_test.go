// Copyright (C) 2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//go:build !cevm

package core

import (
	_ "embed"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/luxfi/crypto"
	cryptocommon "github.com/luxfi/crypto/common"
	"github.com/luxfi/evm/consensus/dummy"
	"github.com/luxfi/geth/accounts/abi"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/core/rawdb"
	"github.com/luxfi/geth/core/types"
	"github.com/luxfi/geth/core/vm"
	"github.com/stretchr/testify/require"
)

// Guardian (luxfi/standard v1.16.5, d48e2cd) on the real host: a 3-of-5 ML-DSA-65 multisig
// that verifies through the mldsa precompile at 0x…012202. Its creation code is the forge
// artifact (solc 0.8.31, via_ir, optimizer 200, cancun). Signers sign the 32-byte digest
// with the FIPS 204 context "lux-evm-precompile-mldsa-v1"; keys are 1952 bytes and
// signatures 3309 bytes, as the precompile expects.

//go:embed testdata/guardian-v1.16.5.hex
var guardianCreationHex string

const guardianCtx = "lux-evm-precompile-mldsa-v1"

type guardianSig struct {
	Index     uint8
	PublicKey []byte
	Signature []byte
}

func TestGuardianHost_ThresholdNonceChain(t *testing.T) {
	creation, err := hex.DecodeString(strings.TrimSpace(guardianCreationHex))
	require.NoError(t, err)

	var sks []*mldsa65.PrivateKey
	var pks [][]byte
	var hashes [5][32]byte
	for i := range 5 {
		var seed [mldsa65.SeedSize]byte
		seed[0], seed[1] = 0xA1, byte(i)
		pk, sk := mldsa65.NewKeyFromSeed(&seed)
		b, err := pk.MarshalBinary()
		require.NoError(t, err)
		require.Len(t, b, 1952)
		sks, pks = append(sks, sk), append(pks, b)
		hashes[i] = [32]byte(crypto.Keccak256(b))
	}
	b32x5, _ := abi.NewType("bytes32[5]", "", nil)
	ctorArgs, err := abi.Arguments{{Type: b32x5}}.Pack(hashes)
	require.NoError(t, err)

	sender, _ := headPinFixtures()
	// The ML-DSA verify precompile is not always-on: the chain config must enable it.
	gspec := poaiGenesisWith(t, "", `"mldsaConfig":{"blockTimestamp":0}`, sender)
	senderKey, _ := crypto.HexToECDSA(senderHexKey)
	guardian := common.Address(crypto.CreateAddress(cryptocommon.Address(sender), 0))

	u256, _ := abi.NewType("uint256", "", nil)
	b32, _ := abi.NewType("bytes32", "", nil)
	addrTy, _ := abi.NewType("address", "", nil)
	u8, _ := abi.NewType("uint8", "", nil)
	bytesTy, _ := abi.NewType("bytes", "", nil)
	sigTy, _ := abi.NewType("tuple[]", "", []abi.ArgumentMarshaling{
		{Name: "index", Type: "uint8"}, {Name: "publicKey", Type: "bytes"}, {Name: "signature", Type: "bytes"}})
	domain := [32]byte(crypto.Keccak256([]byte("lux.guardian.v1")))

	digest := func(chain uint64, nonce uint64, action uint8, payload []byte) []byte {
		enc, err := abi.Arguments{{Type: b32}, {Type: u256}, {Type: addrTy}, {Type: addrTy}, {Type: u256}, {Type: u8}, {Type: b32}}.Pack(
			domain, new(big.Int).SetUint64(chain), guardian, sender, new(big.Int).SetUint64(nonce), action, [32]byte(crypto.Keccak256(payload)))
		require.NoError(t, err)
		return crypto.Keccak256(enc)
	}
	sign := func(i int, d []byte, ctx string) []byte {
		s := make([]byte, mldsa65.SignatureSize)
		require.NoError(t, mldsa65.SignTo(sks[i], d, []byte(ctx), false, s))
		return s
	}
	good := func(i int, d []byte) guardianSig { return guardianSig{uint8(i), pks[i], sign(i, d, guardianCtx)} }
	corrupt := func(s guardianSig) guardianSig {
		b := append([]byte{}, s.Signature...)
		b[100] ^= 1
		s.Signature = b
		return s
	}
	payload := []byte("x")
	authorize := func(sigs []guardianSig) []byte {
		args, err := abi.Arguments{{Type: u8}, {Type: bytesTy}, {Type: sigTy}}.Pack(uint8(1), payload, sigs)
		require.NoError(t, err)
		return append(crypto.Keccak256([]byte("authorize(uint8,bytes,(uint8,bytes,bytes)[])"))[:4], args...)
	}

	d0 := digest(poaiChain, 0, 1, payload)
	d1 := digest(poaiChain, 1, 1, payload)
	d2 := digest(poaiChain, 2, 1, payload)
	type step struct {
		name string
		data []byte
		ok   bool
	}
	steps := []step{
		{"2 of 5 fails", authorize([]guardianSig{good(0, d0), good(1, d0)}), false},
		{"3 of 5 passes (nonce 0 -> 1)", authorize([]guardianSig{good(0, d0), good(1, d0), good(2, d0)}), true},
		{"duplicate signer counts once", authorize([]guardianSig{good(0, d1), good(0, d1), good(0, d1), good(1, d1)}), false},
		{"wrong chain id fails", authorize([]guardianSig{
			{0, pks[0], sign(0, digest(poaiChain+1, 1, 1, payload), guardianCtx)},
			{1, pks[1], sign(1, digest(poaiChain+1, 1, 1, payload), guardianCtx)},
			{2, pks[2], sign(2, digest(poaiChain+1, 1, 1, payload), guardianCtx)}}), false},
		{"replayed nonce fails", authorize([]guardianSig{good(0, d0), good(1, d0), good(2, d0)}), false},
		{"empty-context signatures fail", authorize([]guardianSig{
			{0, pks[0], sign(0, d1, "")}, {1, pks[1], sign(1, d1, "")}, {2, pks[2], sign(2, d1, "")}}), false},
		{"a bad slot does not block the other signers (nonce 1 -> 2)", authorize([]guardianSig{
			corrupt(good(0, d1)), good(1, d1), good(2, d1), good(3, d1)}), true},
		{"a bad slot spends its signer's one attempt", authorize([]guardianSig{
			corrupt(good(0, d2)), good(0, d2), good(1, d2), good(2, d2)}), false},
		{"five bad signatures fail within the gas bound", authorize([]guardianSig{
			corrupt(good(0, d2)), corrupt(good(1, d2)), corrupt(good(2, d2)), corrupt(good(3, d2)), corrupt(good(4, d2))}), false},
	}

	const txGas = 3_000_000
	signer := types.NewLondonSigner(new(big.Int).SetUint64(poaiChain))
	_, chain, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), len(steps)+1, 10, func(i int, gen *BlockGen) {
		var tx *types.Transaction
		if i == 0 {
			tx = types.NewContractCreation(gen.TxNonce(sender), big.NewInt(0), 6_000_000, big.NewInt(poaiGasPx), append(append([]byte{}, creation...), ctorArgs...))
		} else {
			tx = types.NewTransaction(gen.TxNonce(sender), guardian, big.NewInt(0), txGas, big.NewInt(poaiGasPx), steps[i-1].data)
		}
		tx, err := types.SignTx(tx, signer, senderKey)
		require.NoError(t, err)
		gen.AddTx(tx)
	})
	require.NoError(t, err)
	require.Equal(t, types.ReceiptStatusSuccessful, receipts[0][0].Status, "deploy")
	for i, st := range steps {
		require.Equal(t, st.ok, receipts[i+1][0].Status == types.ReceiptStatusSuccessful, st.name)
	}
	// Gas, net of the transaction's intrinsic cost (21,000 + calldata). Each verify is handed
	// VERIFY_GAS = 120,000 (the precompile charges 100,320), so five failing verifies burn at most
	// 5 x 120,000 = 600,000; a passing 3-of-5 spends about 3 x 100,320 plus the rest.
	exec := func(step int) uint64 {
		intrinsic := uint64(21_000)
		for _, c := range steps[step].data {
			if c == 0 {
				intrinsic += 4
			} else {
				intrinsic += 16
			}
		}
		return receipts[step+1][0].GasUsed - intrinsic
	}
	happy, worst := exec(1), exec(len(steps)-1)
	t.Logf("execution gas: 3-of-5 authorize %d; five failing verifies %d", happy, worst)
	require.Greater(t, happy, uint64(300_000))
	require.Less(t, happy, uint64(400_000))
	require.Less(t, worst, uint64(650_000), "five failing verifies burn at most 5 x VERIFY_GAS plus overhead")

	db := rawdb.NewMemoryDatabase()
	bc, err := createBlockChain(db, headPinConfig(), gspec, common.Hash{})
	require.NoError(t, err)
	defer bc.Stop()
	for _, b := range chain {
		require.NoError(t, insertAccept(t, bc, b))
	}
	sdb, err := bc.StateAt(bc.CurrentHeader().Root)
	require.NoError(t, err)
	require.Equal(t, common.BigToHash(big.NewInt(2)), sdb.GetState(guardian, common.Hash{}), "two actions authorized: nonce is 2")
}

// poaiStaticCall is a read-only eth_call against the head state of bc.
func poaiStaticCall(t *testing.T, bc *BlockChain, from, to common.Address, data []byte) []byte {
	t.Helper()
	head := bc.CurrentHeader()
	sdb, err := bc.StateAt(head.Root)
	require.NoError(t, err)
	evm := vm.NewEVM(NewEVMBlockContext(head, bc, nil), sdb, bc.Config(), vm.Config{})
	ret, _, err := evm.StaticCall(from, to, data, 10_000_000)
	require.NoError(t, err)
	return ret
}

// selfTest() verifies a built-in ML-DSA-65 vector through the precompile: true when the
// chain config enables mldsaConfig, false when it is absent (every verify would be invalid).
func TestGuardianHost_SelfTest(t *testing.T) {
	creation, err := hex.DecodeString(strings.TrimSpace(guardianCreationHex))
	require.NoError(t, err)
	var hashes [5][32]byte
	for i := range hashes {
		hashes[i] = [32]byte(crypto.Keccak256([]byte{byte(i + 1)}))
	}
	b32x5, _ := abi.NewType("bytes32[5]", "", nil)
	ctorArgs, err := abi.Arguments{{Type: b32x5}}.Pack(hashes)
	require.NoError(t, err)
	sender, _ := headPinFixtures()
	key, _ := crypto.HexToECDSA(senderHexKey)
	guardian := common.Address(crypto.CreateAddress(cryptocommon.Address(sender), 0))
	selfTest := crypto.Keccak256([]byte("selfTest()"))[:4]

	for name, tc := range map[string]struct {
		extra string
		want  byte
	}{
		"mldsaConfig enabled": {`"mldsaConfig":{"blockTimestamp":0}`, 1},
		"mldsaConfig absent":  {``, 0},
	} {
		t.Run(name, func(t *testing.T) {
			gspec := poaiGenesisWith(t, "", tc.extra, sender)
			signer := types.NewLondonSigner(new(big.Int).SetUint64(poaiChain))
			_, chain, _, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), 1, 10, func(i int, gen *BlockGen) {
				tx, err := types.SignTx(types.NewContractCreation(gen.TxNonce(sender), big.NewInt(0), 6_000_000, big.NewInt(poaiGasPx),
					append(append([]byte{}, creation...), ctorArgs...)), signer, key)
				require.NoError(t, err)
				gen.AddTx(tx)
			})
			require.NoError(t, err)
			bc, err := createBlockChain(rawdb.NewMemoryDatabase(), headPinConfig(), gspec, common.Hash{})
			require.NoError(t, err)
			defer bc.Stop()
			for _, b := range chain {
				require.NoError(t, insertAccept(t, bc, b))
			}
			out := poaiStaticCall(t, bc, sender, guardian, selfTest)
			require.Len(t, out, 32)
			require.Equal(t, tc.want, out[31], "selfTest() return value")
		})
	}
}
