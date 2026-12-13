// Copyright (C) 2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//go:build !cevm

package core

import (
	"crypto/ecdsa"
	_ "embed"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/holiman/uint256"
	"github.com/luxfi/crypto"
	cryptocommon "github.com/luxfi/crypto/common"
	"github.com/luxfi/evm/consensus/dummy"
	"github.com/luxfi/geth/accounts/abi"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/core/rawdb"
	"github.com/luxfi/geth/core/types"
	"github.com/luxfi/precompile/poai"
	"github.com/stretchr/testify/require"
)

// GenesisClaim (hanzoai/contracts genesis-v1.16 d1809ac) behaviour on the real host: a leaf above
// the day's remainder goes pending and executes after the delay, a Guardian pause blocks execution,
// and a signer rotation invalidates pending claims. The contract is compiled from that source with
// the test's own Timelock (an account), signer and Guardian, since the state file's immutables name
// the production Timelock; the state-file code itself is covered by TestPoAIHost_GenesisClaimFund.

//go:embed testdata/genesisclaim-src-d1809ac.hex
var genesisClaimSrcHex string

type gcWorld struct {
	t        *testing.T
	gspec    *Genesis
	sender   common.Address
	senderK  *ecdsa.PrivateKey
	timelock *ecdsa.PrivateKey
	signer   *ecdsa.PrivateKey // the IAM attestation key
	holders  []*ecdsa.PrivateKey
	guardian common.Address
	gc       common.Address
	gKeys    []*mldsa65.PrivateKey
	gPubs    [][]byte
	leaves   [][32]byte
	keys     [][32]byte
	amts     []*big.Int
	root     [32]byte
	cap      *big.Int
}

func addrOf(k *ecdsa.PrivateKey) common.Address {
	return common.Address(crypto.PubkeyToAddress(k.PublicKey))
}

func newGCWorld(t *testing.T) *gcWorld {
	w := &gcWorld{t: t}
	w.sender, _ = headPinFixtures()
	w.senderK, _ = crypto.HexToECDSA(senderHexKey)
	mk := func(n int) *ecdsa.PrivateKey {
		k, err := crypto.HexToECDSA(fmt.Sprintf("%064x", 0xBEEF00+n))
		require.NoError(t, err)
		return k
	}
	w.timelock, w.signer = mk(1), mk(2)
	for i := range 4 {
		w.holders = append(w.holders, mk(10+i))
	}
	w.guardian = common.Address(crypto.CreateAddress(cryptocommon.Address(w.sender), 0))
	w.gc = common.Address(crypto.CreateAddress(cryptocommon.Address(w.sender), 1))
	w.cap = new(big.Int).Mul(big.NewInt(1000), big.NewInt(1e18))
	e18 := func(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }
	// leaf 0: 5 AI (under the 10 AI daily limit); leaves 1-3: 100, 50, 60 AI (each waits)
	w.amts = []*big.Int{e18(5), e18(100), e18(50), e18(60)}
	for i := range w.amts {
		var k [32]byte
		k[31], k[0] = byte(i+1), 0x1D
		w.keys = append(w.keys, k)
		w.leaves = append(w.leaves, w.leaf(k, w.amts[i]))
	}
	l01, l23 := poaiHash2(w.leaves[0], w.leaves[1]), poaiHash2(w.leaves[2], w.leaves[3])
	w.root = poaiHash2(l01, l23)

	w.gspec = poaiGenesisWith(t, aiBody(t, "native", 0), `"mldsaConfig":{"blockTimestamp":0}`, w.sender)
	fund := new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))
	for _, k := range append([]*ecdsa.PrivateKey{w.timelock}, w.holders...) {
		w.gspec.Alloc[addrOf(k)] = types.Account{Balance: new(big.Int).Set(fund)}
	}
	for i := range 5 {
		var seed [mldsa65.SeedSize]byte
		seed[0], seed[1] = 0xA1, byte(i)
		pk, sk := mldsa65.NewKeyFromSeed(&seed)
		b, _ := pk.MarshalBinary()
		w.gKeys, w.gPubs = append(w.gKeys, sk), append(w.gPubs, b)
	}
	return w
}

func (w *gcWorld) leaf(key [32]byte, amount *big.Int) [32]byte {
	tag := crypto.Keccak256([]byte("hanzo/genesis-claim/leaf/v1"))
	return [32]byte(crypto.Keccak256(tag, common.BigToHash(new(big.Int).SetUint64(poaiChain)).Bytes(), key[:], common.BigToHash(amount).Bytes()))
}

// proof of leaf i in the 4-leaf sorted-pair tree.
func (w *gcWorld) proof(i int) [][32]byte {
	l01, l23 := poaiHash2(w.leaves[0], w.leaves[1]), poaiHash2(w.leaves[2], w.leaves[3])
	if i < 2 {
		return [][32]byte{w.leaves[i^1], l23}
	}
	return [][32]byte{w.leaves[i^1], l01}
}

// attest is IAM's EIP-712 Claim(key,recipient,amount,deadline) signature under the contract's domain.
func (w *gcWorld) attest(by *ecdsa.PrivateKey, i int, recipient common.Address, deadline uint64) []byte {
	b32, _ := abi.NewType("bytes32", "", nil)
	u256, _ := abi.NewType("uint256", "", nil)
	addrTy, _ := abi.NewType("address", "", nil)
	h := func(s string) [32]byte { return [32]byte(crypto.Keccak256([]byte(s))) }
	dom, err := abi.Arguments{{Type: b32}, {Type: b32}, {Type: b32}, {Type: u256}, {Type: addrTy}}.Pack(
		h("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"), h("HanzoGenesisClaim"), h("1"),
		new(big.Int).SetUint64(poaiChain), w.gc)
	require.NoError(w.t, err)
	st, err := abi.Arguments{{Type: b32}, {Type: b32}, {Type: addrTy}, {Type: u256}, {Type: u256}}.Pack(
		h("Claim(bytes32 key,address recipient,uint256 amount,uint256 deadline)"), w.keys[i], recipient, w.amts[i], new(big.Int).SetUint64(deadline))
	require.NoError(w.t, err)
	digest := crypto.Keccak256([]byte{0x19, 0x01}, crypto.Keccak256(dom), crypto.Keccak256(st))
	sig, err := crypto.Sign(digest, by)
	require.NoError(w.t, err)
	sig[64] += 27
	return sig
}

func (w *gcWorld) guardianPause(nonce int64) []byte {
	b32, _ := abi.NewType("bytes32", "", nil)
	u256, _ := abi.NewType("uint256", "", nil)
	addrTy, _ := abi.NewType("address", "", nil)
	u8, _ := abi.NewType("uint8", "", nil)
	enc, err := abi.Arguments{{Type: b32}, {Type: u256}, {Type: addrTy}, {Type: addrTy}, {Type: u256}, {Type: u8}, {Type: b32}}.Pack(
		[32]byte(crypto.Keccak256([]byte("lux.guardian.v1"))), new(big.Int).SetUint64(poaiChain), w.guardian, w.gc, big.NewInt(nonce), uint8(2),
		[32]byte(crypto.Keccak256(nil)))
	require.NoError(w.t, err)
	d := crypto.Keccak256(enc)
	var sigs []guardianSig
	for i := range 3 {
		s := make([]byte, mldsa65.SignatureSize)
		require.NoError(w.t, mldsa65.SignTo(w.gKeys[i], d, []byte(guardianCtx), false, s))
		sigs = append(sigs, guardianSig{uint8(i), w.gPubs[i], s})
	}
	sigTy, _ := abi.NewType("tuple[]", "", []abi.ArgumentMarshaling{{Name: "index", Type: "uint8"}, {Name: "publicKey", Type: "bytes"}, {Name: "signature", Type: "bytes"}})
	args, err := abi.Arguments{{Type: sigTy}}.Pack(sigs)
	require.NoError(w.t, err)
	return append(crypto.Keccak256([]byte("guardianPause((uint8,bytes,bytes)[])"))[:4], args...)
}

func hexBytes(t *testing.T, h string) []byte {
	b, err := hex.DecodeString(strings.TrimSpace(h))
	require.NoError(t, err)
	return b
}

type gcStep struct {
	name   string
	from   *ecdsa.PrivateKey
	to     *common.Address // nil: creation
	data   []byte
	offset int64 // seconds added to this block's time
	ok     bool
}

func (w *gcWorld) call(sig string, ts []abi.Type, vals ...any) []byte {
	args := make(abi.Arguments, len(ts))
	for i, ty := range ts {
		args[i] = abi.Argument{Type: ty}
	}
	b, err := args.Pack(vals...)
	require.NoError(w.t, err)
	return append(crypto.Keccak256([]byte(sig))[:4], b...)
}

// setup is the shared prefix: Guardian, GenesisClaim, the anchor naming the one-leaf funding root, and fund().
func (w *gcWorld) setup() []gcStep {
	t := w.t
	b32x5, _ := abi.NewType("bytes32[5]", "", nil)
	var hashes [5][32]byte
	for i := range hashes {
		hashes[i] = [32]byte(crypto.Keccak256(w.gPubs[i]))
	}
	gctor, err := abi.Arguments{{Type: b32x5}}.Pack(hashes)
	require.NoError(t, err)
	b32, _ := abi.NewType("bytes32", "", nil)
	addrTy, _ := abi.NewType("address", "", nil)
	u256, _ := abi.NewType("uint256", "", nil)
	cctor, err := abi.Arguments{{Type: b32}, {Type: addrTy}, {Type: addrTy}, {Type: u256}, {Type: addrTy}, {Type: u256}}.Pack(
		w.root, addrOf(w.timelock), addrOf(w.signer), w.cap, w.guardian, new(big.Int).Mul(big.NewInt(10), big.NewInt(1e18)))
	require.NoError(t, err)

	var fkey [32]byte
	copy(fkey[12:], w.gc[:])
	fleaf := poai.ClaimLeaf(fkey, uint256.MustFromBig(w.cap))
	att := poai.AnchorAttestation{ChainID: poaiChain, Generation: 1, AnchorDigest: [32]byte{0xD1}, SeqFloor: 1,
		Era: 0, ReplayEpochs: 85, ClaimsRoot: fleaf, Cumulative: *uint256.MustFromBig(w.cap)}
	fund := append(crypto.Keccak256([]byte("fund(bytes32[])"))[:4], make([]byte, 64)...)
	fund[4+31] = 0x20
	ai := poaiAddr
	return []gcStep{
		{"deploy Guardian", w.senderK, nil, append(hexBytes(t, guardianCreationHex), gctor...), 0, true},
		{"deploy GenesisClaim", w.senderK, nil, append(hexBytes(t, genesisClaimSrcHex), cctor...), 0, true},
		{"anchor", w.senderK, &ai, poaiCall(poaiAnchSel, poaiEnvelope(t, att.Marshal(), 3)), 0, true},
		{"fund", w.senderK, &w.gc, fund, 0, true},
	}
}

func (w *gcWorld) claim(i int, holder *ecdsa.PrivateKey, by *ecdsa.PrivateKey, deadline uint64) []byte {
	b32, _ := abi.NewType("bytes32", "", nil)
	u256, _ := abi.NewType("uint256", "", nil)
	addrTy, _ := abi.NewType("address", "", nil)
	b32s, _ := abi.NewType("bytes32[]", "", nil)
	bytesTy, _ := abi.NewType("bytes", "", nil)
	return w.call("claim(bytes32,uint256,bytes32[],address,uint256,bytes)", []abi.Type{b32, u256, b32s, addrTy, u256, bytesTy},
		w.keys[i], w.amts[i], w.proof(i), addrOf(holder), new(big.Int).SetUint64(deadline), w.attest(by, i, addrOf(holder), deadline))
}

func (w *gcWorld) execPending(i int) []byte {
	b32, _ := abi.NewType("bytes32", "", nil)
	return w.call("executePending(bytes32)", []abi.Type{b32}, w.keys[i])
}

// run executes steps one per block and returns the receipts and the inserted chain's head state reader.
func (w *gcWorld) run(steps []gcStep) ([]types.Receipts, *BlockChain) {
	t := w.t
	signer := types.NewLondonSigner(new(big.Int).SetUint64(poaiChain))
	_, chain, receipts, err := GenerateChainWithGenesis(w.gspec, dummy.NewCoinbaseFaker(), len(steps), 10, func(i int, gen *BlockGen) {
		st := steps[i]
		if st.offset != 0 {
			gen.OffsetTime(st.offset)
		}
		from := addrOf(st.from)
		var tx *types.Transaction
		if st.to == nil {
			tx = types.NewContractCreation(gen.TxNonce(from), big.NewInt(0), 7_000_000, big.NewInt(poaiGasPx), st.data)
		} else {
			tx = types.NewTransaction(gen.TxNonce(from), *st.to, big.NewInt(0), 2_000_000, big.NewInt(poaiGasPx), st.data)
		}
		tx, err := types.SignTx(tx, signer, st.from)
		require.NoError(t, err)
		gen.AddTx(tx)
	})
	require.NoError(t, err)
	for i, st := range steps {
		require.Equal(t, st.ok, receipts[i][0].Status == types.ReceiptStatusSuccessful, "step %d: %s", i, st.name)
	}
	bc, err := createBlockChain(rawdb.NewMemoryDatabase(), headPinConfig(), w.gspec, common.Hash{})
	require.NoError(t, err)
	t.Cleanup(bc.Stop)
	for _, b := range chain {
		require.NoError(t, insertAccept(t, bc, b))
	}
	return receipts, bc
}

func (w *gcWorld) word(bc *BlockChain, sig string, args ...[32]byte) *big.Int {
	data := crypto.Keccak256([]byte(sig))[:4]
	for _, a := range args {
		data = append(data, a[:]...)
	}
	out := poaiStaticCall(w.t, bc, w.sender, w.gc, data)
	return new(big.Int).SetBytes(out[:32])
}

const (
	gcMinDelay = 7 * 24 * 3600
	gcDay      = int64(24 * 3600)
	gcPending  = 14 * gcDay
)

func TestGenesisClaimHost_PendingExecutesAfterDelay(t *testing.T) {
	w := newGCWorld(t)
	dl := poaiT0 + 365*uint64(gcDay)
	steps := append(w.setup(), []gcStep{
		{"small claim pays at once", w.senderK, &w.gc, w.claim(0, w.holders[0], w.signer, dl), 0, true},
		{"large claim goes pending", w.senderK, &w.gc, w.claim(1, w.holders[1], w.signer, dl), 0, true},
		{"cannot execute inside the delay", w.holders[1], &w.gc, w.execPending(1), 0, false},
		{"only the recipient executes", w.senderK, &w.gc, w.execPending(1), gcPending + 1, false},
		{"recipient executes after the delay", w.holders[1], &w.gc, w.execPending(1), 0, true},
	}...)
	_, bc := w.run(steps)
	e18 := func(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }
	require.Equal(t, e18(105), w.word(bc, "paid()"), "5 direct + 100 after the delay")
	require.Zero(t, w.word(bc, "reserved()").Sign(), "nothing left reserved")
	require.Equal(t, uint64(1), w.word(bc, "claimed(bytes32)", w.keys[1]).Uint64())
}

// A stolen IAM signer files a large claim at F. The Guardian pauses an hour later: the pending claim's whole
// delay restarts at the pause, so nothing pays at F+14d, and it pays once pauseStart+14d has passed.
func TestGenesisClaimHost_GuardianPauseRestartsPendingDelay(t *testing.T) {
	w := newGCWorld(t)
	dl := poaiT0 + 365*uint64(gcDay)
	steps := append(w.setup(), []gcStep{
		{"stolen signer files a large claim (F)", w.senderK, &w.gc, w.claim(2, w.holders[2], w.signer, dl), 0, true},
		{"guardian pauses at F+1h", w.senderK, &w.gc, w.guardianPause(0), 3600, true},
		{"claims blocked while paused", w.senderK, &w.gc, w.claim(3, w.holders[3], w.signer, dl), 0, false},
		{"execution blocked while paused", w.holders[2], &w.gc, w.execPending(2), gcDay, false},
		{"nothing pays at F+14d: the pause lapsed, the restarted delay has not", w.holders[2], &w.gc, w.execPending(2), 14*gcDay - 3600 - gcDay - 40, false},
		{"pays at F+14d+1h", w.holders[2], &w.gc, w.execPending(2), 3600, true},
	}...)
	_, bc := w.run(steps)
	require.Equal(t, new(big.Int).Mul(big.NewInt(50), big.NewInt(1e18)), w.word(bc, "paid()"))
	require.Zero(t, w.word(bc, "reserved()").Sign())
}

// unpause lifts the pause and nothing else: pauseStart (the restart of every earlier pending claim) and the
// guardian's cooldown both stand, so a lifted pause cannot be followed by a second one before nextPauseAt.
func TestGenesisClaimHost_UnpauseLeavesCooldownAndRestart(t *testing.T) {
	w := newGCWorld(t)
	dl := poaiT0 + 365*uint64(gcDay)
	steps := append(w.setup(), []gcStep{
		{"large claim goes pending (F)", w.senderK, &w.gc, w.claim(1, w.holders[1], w.signer, dl), 0, true},
		{"guardian pauses at F+1h", w.senderK, &w.gc, w.guardianPause(0), 3600, true},
		{"timelock unpauses", w.timelock, &w.gc, w.call("unpause()", nil), 60, true},
		{"claims flow again", w.senderK, &w.gc, w.claim(0, w.holders[0], w.signer, dl), 0, true},
		{"second pause refused inside the cooldown", w.senderK, &w.gc, w.guardianPause(1), 3600, false},
		{"pending claim still waits for the restarted delay", w.holders[1], &w.gc, w.execPending(1), 14*gcDay - 2*3600 - 100, false},
		{"pays at pauseStart+14d", w.holders[1], &w.gc, w.execPending(1), 3600, true},
	}...)
	_, bc := w.run(steps)
	pauseStart, nextPauseAt := w.word(bc, "pauseStart()"), w.word(bc, "nextPauseAt()")
	require.Equal(t, new(big.Int).Add(pauseStart, big.NewInt(14*gcDay)), nextPauseAt, "cooldown runs from the original expiry, not the unpause")
	require.Equal(t, new(big.Int).Mul(big.NewInt(105), big.NewInt(1e18)), w.word(bc, "paid()"))
}

// Lowering the daily limit below what has already paid today must not revert claims (the subtraction
// saturates): a claim that no longer fits goes pending instead.
func TestGenesisClaimHost_LoweredDailyLimitSendsClaimsPending(t *testing.T) {
	w := newGCWorld(t)
	dl := poaiT0 + 365*uint64(gcDay)
	e18 := func(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }
	steps := append(w.setup(), []gcStep{
		{"5 AI fits the 10 AI limit and pays", w.senderK, &w.gc, w.claim(0, w.holders[0], w.signer, dl), 0, true},
		{"timelock lowers the limit to 3 AI, under what paid today", w.timelock, &w.gc, w.call("setDailyLimit(uint256)", []abi.Type{mustU256Ty()}, e18(3)), 0, true},
		{"a claim after the drop goes pending, no underflow", w.senderK, &w.gc, w.claim(1, w.holders[1], w.signer, dl), 0, true},
	}...)
	_, bc := w.run(steps)
	require.Equal(t, e18(5), w.word(bc, "paid()"), "only the first claim paid")
	require.Equal(t, e18(100), w.word(bc, "reserved()"), "the second is reserved and waits")
	require.Equal(t, e18(3), w.word(bc, "dailyLimit()"))
}

func TestGenesisClaimHost_SignerRotationInvalidatesPending(t *testing.T) {
	w := newGCWorld(t)
	dl := poaiT0 + 365*uint64(gcDay)
	newSigner, _ := crypto.HexToECDSA(fmt.Sprintf("%064x", 0xBEEF99))
	steps := append(w.setup(), []gcStep{
		{"timelock sets the delay to its 7-day floor", w.timelock, &w.gc, w.call("setPendingDelay(uint256)", []abi.Type{mustU256Ty()}, big.NewInt(gcMinDelay)), 0, true},
		{"large claim goes pending", w.senderK, &w.gc, w.claim(1, w.holders[1], w.signer, dl), 0, true},
		{"timelock rotates the signer", w.timelock, &w.gc, w.call("setSigner(address)", []abi.Type{mustAddrTy()}, addrOf(newSigner)), 0, true},
		{"stale pending claim does not pay", w.holders[1], &w.gc, w.execPending(1), gcMinDelay + 1, true},
		{"old signer's attestation is refused", w.senderK, &w.gc, w.claim(1, w.holders[1], w.signer, dl+uint64(gcMinDelay)), 0, false},
		{"re-filed under the new signer", w.senderK, &w.gc, w.claim(1, w.holders[1], newSigner, dl+uint64(gcMinDelay)), 0, true},
		{"executes after a fresh delay", w.holders[1], &w.gc, w.execPending(1), gcMinDelay + 1, true},
	}...)
	_, bc := w.run(steps)
	require.Equal(t, uint64(1), w.word(bc, "signerEpoch()").Uint64())
	require.Equal(t, new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18)), w.word(bc, "paid()"), "paid once, after the re-file")
	require.Zero(t, w.word(bc, "reserved()").Sign())
}

func mustAddrTy() abi.Type {
	ty, _ := abi.NewType("address", "", nil)
	return ty
}

func mustU256Ty() abi.Type {
	ty, _ := abi.NewType("uint256", "", nil)
	return ty
}
