// Copyright (C) 2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//go:build !cevm

package core

import (
	"crypto/ecdsa"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/holiman/uint256"
	"github.com/luxfi/crypto"
	"github.com/luxfi/evm/consensus/dummy"
	"github.com/luxfi/evm/params"
	"github.com/luxfi/evm/params/extras"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/core/rawdb"
	"github.com/luxfi/geth/core/types"
	"github.com/luxfi/geth/core/vm"
	"github.com/luxfi/ids"
	"github.com/luxfi/precompile/ai"
	"github.com/luxfi/precompile/poai"
	"github.com/luxfi/warp"
	"github.com/stretchr/testify/require"

	// The one import that makes every Lux chain able to load the PoAI module.
	_ "github.com/luxfi/evm/precompile/registry"
)

// A genesis that carries aiMiningConfig activates the Proof-of-AI precompile at
// 0x0300…00 on the host EVM. The tests boot a chain from that genesis, apply the
// A-chain anchor, mint through a real transaction with a real ML-DSA-65 quorum, and
// restart. Attester keys are the deterministic seeds {0xA1,i} of precompile
// poai/testdata/attesters.json.

const (
	poaiNet     = uint32(7)
	poaiT0      = uint64(1_795_000_000) // genesis time: past, after era 0 epoch 0 closed
	poaiEra0    = uint64(1_780_000_000) // era 0 start: the first anchor needs epoch 84 closed by block time
	poaiToken   = "0x00000000000000000000000000000000000a1a1a"
	poaiAttPk0  = "0x0a50fc80e5b73848e5cd5ba7b01846d3109da00868211d6e2b44f033e3e9ecc6"
	poaiGasPx   = 300_000_000_000
	poaiTxGas   = 5_000_000
	poaiMintSel = uint32(0x07000000)
	poaiAnchSel = uint32(0x0c000000)
)

var (
	// poaiChain is the EVM chain id under test; the GenesisClaim test sets it per chain.
	poaiChain  = uint64(36963)
	poaiAddr   = common.HexToAddress("0x0300000000000000000000000000000000000000")
	poaiAChain = ids.ID{0xAC, 1}
)

func poaiKeys(t *testing.T) (pubs []string, keys []*mldsa65.PrivateKey) {
	for i := range 4 {
		var seed [mldsa65.SeedSize]byte
		seed[0], seed[1] = 0xA1, byte(i)
		pk, sk := mldsa65.NewKeyFromSeed(&seed)
		b, err := pk.MarshalBinary()
		require.NoError(t, err)
		pubs = append(pubs, "0x"+hex.EncodeToString(b))
		keys = append(keys, sk)
	}
	require.Equal(t, poaiAttPk0, pubs[0][:len(poaiAttPk0)], "seed {0xA1,0} must be attesters.json index 0")
	return
}

// aiBody is the aiMiningConfig object; upgrade is its activation block.
func aiBody(t *testing.T, asset string, ts uint64) string {
	pubs, _ := poaiKeys(t)
	pj, _ := json.Marshal(pubs)
	extra := ""
	if asset == "erc20" {
		extra = fmt.Sprintf(`,"token":%q,"balanceSlot":0,"supplySlot":2`, poaiToken)
	}
	return fmt.Sprintf(`{"upgrade":{"blockTimestamp":%d},"chainId":%d,"networkId":%d,"aChainId":"0x%x","generation":1,`+
		`"attesters":%s,"threshold":3,"asset":%q,"genesisStart":%d%s}`,
		ts, poaiChain, poaiNet, poaiAChain[:], pj, asset, poaiEra0, extra)
}

func poaiGenesis(t *testing.T, aiInGenesis string, sender common.Address) *Genesis {
	return poaiGenesisWith(t, aiInGenesis, "", sender)
}

// poaiGenesisWith adds raw extra config members (e.g. `"mldsaConfig":{"blockTimestamp":0}`).
func poaiGenesisWith(t *testing.T, aiInGenesis, extra string, sender common.Address) *Genesis {
	cfg := fmt.Sprintf(`"berlinBlock":0,"byzantiumBlock":0,"chainId":%d,"constantinopleBlock":0,
    "durangoTimestamp":0,"quasarTimestamp":0,"eip150Block":0,"eip155Block":0,"eip158Block":0,"evmTimestamp":0,
    "homesteadBlock":0,"istanbulBlock":0,"londonBlock":0,"muirGlacierBlock":0,"petersburgBlock":0,
    "terminalTotalDifficulty":0,
    "feeConfig":{"baseFeeChangeDenominator":36,"blockGasCostStep":200000,"gasLimit":12000000,
      "maxBlockGasCost":1000000,"minBaseFee":25000000000,"minBlockGasCost":0,"targetBlockRate":2,"targetGas":15000000}`, poaiChain)
	if aiInGenesis != "" {
		cfg += `,"aiMiningConfig":` + aiInGenesis
	}
	if extra != "" {
		cfg += "," + extra
	}
	// The erc20-mode token is a deployed contract (code): an account holding only storage
	// is an empty account and is removed on finalise.
	js := fmt.Sprintf(`{"alloc":{%q:{"balance":"0x193e5939a08ce9dbd480000000"},`+
		`"00000000000000000000000000000000000a1a1a":{"balance":"0x0","code":"0x00"}},"baseFeePerGas":"0x5d21dba00",
    "config":{%s},"difficulty":"0x0","gasLimit":"0xb71b00","number":"0x0","timestamp":"0x%x"}`,
		sender.Hex()[2:], cfg, poaiT0)
	var g Genesis
	require.NoError(t, json.Unmarshal([]byte(js), &g))
	// Genesis.UnmarshalJSON reads only the geth half of "config"; the host's own
	// half (fee config, precompile keys) comes through ChainConfigJSON, as luxd loads it.
	var cc params.ChainConfigJSON
	require.NoError(t, json.Unmarshal([]byte("{"+cfg+"}"), &cc))
	g.Config = cc.ChainConfig
	// As the VM does at boot: Durango -> Shanghai (PUSH0), Quasar -> Cancun (MCOPY) in the EVM rules.
	require.NoError(t, params.SetEthUpgrades(g.Config))
	return &g
}

// envelope: an A-chain attestation of payload signed by the first `signers` attesters.
func poaiEnvelope(t *testing.T, payload []byte, signers int) []byte {
	_, keys := poaiKeys(t)
	return poaiEnvelopeG(t, payload, 1, keys, signers)
}

// poaiEnvelopeG signs under signer generation gen with the first `signers` of keys.
func poaiEnvelopeG(t *testing.T, payload []byte, gen uint32, keys []*mldsa65.PrivateKey, signers int) []byte {
	m := &warp.Message{NetworkID: poaiNet, SourceChainID: poaiAChain, SourceGeneration: uint64(gen),
		HashSuiteID: warp.MessageHashProfileTag, Payload: payload}
	d := m.ID()
	msg := warp.MLDSASigningBytes(d)
	var set []byte
	for i := range signers {
		sig := make([]byte, mldsa65.SignatureSize)
		require.NoError(t, mldsa65.SignTo(keys[i], msg, nil, false, sig))
		set = binary.BigEndian.AppendUint16(set, uint16(i))
		set = append(set, sig...)
	}
	e, err := warp.NewEnvelope(m, warp.BitSetSignature{}, nil, set)
	require.NoError(t, err)
	b, err := e.Bytes()
	require.NoError(t, err)
	return b
}

func poaiCall(sel uint32, envelope []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, sel), envelope...)
}

func poaiRecord(p poai.Params) poai.Record {
	r := poai.Record{ClaimID: [32]byte{1}, DestChain: poaiChain, User: [20]byte{0xAA, 1}, Provider: [20]byte{0xBB, 1},
		Quality: 100, Requests: 1, Era: 0, Epoch: 0, EraEpochs: p.EraEpochs, Work: 100, EpochWork: 100,
		ParamsEpoch: p.Epoch, Seq: 1, Issued: poaiT0 - 1_000, Expiry: poaiT0 + 4_000}
	r.EpochBudget = poai.EpochBudget(0, p.EraEpochs)
	r.Gross = poai.Payout(&r.EpochBudget, &p.Ceiling, 1, r.Work, r.EpochWork)
	r.Fee = r.Gross // Record v2: the A-chain burned at least what the claim emits
	r.CumulativeAfter = r.Gross
	return r
}

func poaiTx(t *testing.T, gen *BlockGen, from common.Address, key interface{}, data []byte) {
	k, _ := crypto.HexToECDSA(senderHexKey)
	tx, err := types.SignTx(types.NewTransaction(gen.TxNonce(from), poaiAddr, big.NewInt(0), poaiTxGas,
		big.NewInt(poaiGasPx), data), types.NewLondonSigner(new(big.Int).SetUint64(poaiChain)), k)
	require.NoError(t, err)
	gen.AddTx(tx)
}

func poaiRun(t *testing.T, asset string, viaUpgrade bool) {
	sender, _ := headPinFixtures()
	p := poai.Default(poaiEra0)
	rec := poaiRecord(p)
	user, provider := poai.Split(&rec.Gross, &p)
	require.False(t, rec.Gross.IsZero())

	var gspec *Genesis
	if viaUpgrade {
		gspec = poaiGenesis(t, "", sender)
		var up extras.PrecompileUpgrade
		require.NoError(t, json.Unmarshal([]byte(`{"aiMiningConfig":`+aiBody(t, asset, poaiT0+5)+`}`), &up))
		ex := params.GetExtra(gspec.Config)
		ex.PrecompileUpgrades = append(ex.PrecompileUpgrades, up)
		require.NoError(t, ex.Verify())
	} else {
		gspec = poaiGenesis(t, aiBody(t, asset, 0), sender)
	}
	ex := params.GetExtra(gspec.Config)
	require.NoError(t, ex.Verify())

	anchor := poai.AnchorAttestation{ChainID: poaiChain, Generation: 1, AnchorDigest: [32]byte{0xD1}, SeqFloor: 1}
	anchorTx := poaiCall(poaiAnchSel, poaiEnvelope(t, anchor.Marshal(), 3))
	mintTx := poaiCall(poaiMintSel, poaiEnvelope(t, rec.Marshal(), 3))

	// block 1: activation (upgrade mode) + anchor + mint; block 2: replay of the same claim.
	genDB, chain, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), 2, 10, func(i int, gen *BlockGen) {
		switch i {
		case 0:
			poaiTx(t, gen, sender, nil, anchorTx)
			poaiTx(t, gen, sender, nil, mintTx)
		case 1:
			poaiTx(t, gen, sender, nil, mintTx)
		}
	})
	require.NoError(t, err)
	require.Len(t, receipts[0], 2)
	require.Equal(t, types.ReceiptStatusSuccessful, receipts[0][0].Status, "anchor must apply")
	require.Equal(t, types.ReceiptStatusSuccessful, receipts[0][1].Status, "mint must credit")
	require.Equal(t, types.ReceiptStatusFailed, receipts[1][0].Status, "a replayed claim must be refused")

	db := rawdb.NewMemoryDatabase()
	cfg := headPinConfig()
	bc, err := createBlockChain(db, cfg, gspec, common.Hash{})
	require.NoError(t, err)
	for _, b := range chain {
		require.NoError(t, insertAccept(t, bc, b))
	}
	check := func(bc *BlockChain) {
		sdb, err := bc.StateAt(bc.CurrentHeader().Root)
		require.NoError(t, err)
		require.Equal(t, []byte{0x1}, sdb.GetCode(poaiAddr), "precompile marker at 0x03…00")
		u, pr := common.Address(rec.User), common.Address(rec.Provider)
		if asset == "native" {
			require.Equal(t, user, *sdb.GetBalance(u), "user share")
			require.Equal(t, provider, *sdb.GetBalance(pr), "provider share")
			return
		}
		require.True(t, sdb.GetBalance(u).IsZero() && sdb.GetBalance(pr).IsZero(), "erc20 mode never touches the native coin")
		slot := func(a common.Address) common.Hash {
			var pre [64]byte
			copy(pre[12:], a[:])
			return common.BytesToHash(crypto.Keccak256(pre[:]))
		}
		tok := common.HexToAddress(poaiToken)
		require.Equal(t, user.Bytes32(), [32]byte(sdb.GetState(tok, slot(u))))
		require.Equal(t, provider.Bytes32(), [32]byte(sdb.GetState(tok, slot(pr))))
		var sum uint256.Int
		sum.Add(&user, &provider)
		require.Equal(t, sum.Bytes32(), [32]byte(sdb.GetState(tok, common.BigToHash(big.NewInt(2)))), "totalSupply")
	}
	check(bc)

	// restart on the same db: state persists, and the claim stays spent.
	head := bc.CurrentHeader().Hash()
	bc.Stop()
	re, err := createBlockChain(db, cfg, gspec, head)
	require.NoError(t, err)
	defer re.Stop()
	require.Equal(t, head, re.CurrentHeader().Hash())
	check(re)

	next, nrec, err := GenerateChain(gspec.Config, chain[1], dummy.NewCoinbaseFaker(), genDB, 1, 10, func(i int, gen *BlockGen) {
		poaiTx(t, gen, sender, nil, mintTx)
	})
	require.NoError(t, err)
	require.Equal(t, types.ReceiptStatusFailed, nrec[0][0].Status, "replay after restart must still be refused")
	require.NoError(t, insertAccept(t, re, next[0]))
	check(re)
}

func TestPoAIHost_GenesisNative(t *testing.T) { poaiRun(t, "native", false) }
func TestPoAIHost_GenesisERC20(t *testing.T)  { poaiRun(t, "erc20", false) }
func TestPoAIHost_UpgradeNative(t *testing.T) { poaiRun(t, "native", true) }
func TestPoAIHost_UpgradeERC20(t *testing.T)  { poaiRun(t, "erc20", true) }

// A forged quorum (below threshold) is refused by the real EVM path.
func TestPoAIHost_BelowThresholdRefused(t *testing.T) {
	sender, _ := headPinFixtures()
	gspec := poaiGenesis(t, aiBody(t, "native", 0), sender)
	anchor := poai.AnchorAttestation{ChainID: poaiChain, Generation: 1, AnchorDigest: [32]byte{0xD1}, SeqFloor: 1}
	_, _, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), 1, 10, func(i int, gen *BlockGen) {
		poaiTx(t, gen, sender, nil, poaiCall(poaiAnchSel, poaiEnvelope(t, anchor.Marshal(), 2)))
	})
	require.NoError(t, err)
	require.Equal(t, types.ReceiptStatusFailed, receipts[0][0].Status)
}

// The module is never disable-able: a disable entry is refused when the config is
// parsed or verified, so the self-destruct in ApplyPrecompileActivations is never
// reachable for aiMiningConfig (it would wipe the spent-claim set).
func TestPoAIHost_DisableRefused(t *testing.T) {
	sender, _ := headPinFixtures()
	for _, name := range []string{"after enable", "standalone"} {
		gspec := poaiGenesis(t, "", sender)
		if name == "after enable" {
			gspec = poaiGenesis(t, aiBody(t, "native", 0), sender)
		}
		ex := params.GetExtra(gspec.Config)
		require.NoError(t, ex.Verify(), name)
		body := fmt.Sprintf(`{"aiMiningConfig":{"upgrade":{"blockTimestamp":%d,"disable":true},`+
			`"chainId":%d,"networkId":%d,"aChainId":"0x%x","generation":1}}`, poaiT0+100, poaiChain, poaiNet, poaiAChain[:])
		var up extras.PrecompileUpgrade
		if err := json.Unmarshal([]byte(body), &up); err != nil {
			t.Logf("%s: refused at parse: %v", name, err)
			continue
		}
		ex.PrecompileUpgrades = append(ex.PrecompileUpgrades, up)
		err := ex.Verify()
		require.Error(t, err, "%s: a disable upgrade must be refused", name)
		t.Logf("%s: refused at verify: %v", name, err)
	}
}

// nextSet is generation 2's attesters: n ML-DSA-65 keys from seeds {0xB1,i}.
func poaiNextSet(n int) (pubs [][]byte, keys []*mldsa65.PrivateKey) {
	for i := range n {
		var seed [mldsa65.SeedSize]byte
		seed[0], seed[1] = 0xB1, byte(i)
		pk, sk := mldsa65.NewKeyFromSeed(&seed)
		b, _ := pk.MarshalBinary()
		pubs, keys = append(pubs, b), append(keys, sk)
	}
	return
}

// A signer-set rotation to the largest legal set (31 keys) goes through the real EVM
// path: the old quorum signs the handoff, refused handoffs (32 keys, sub-quorum
// threshold, Corona key) change nothing, and a mint then needs the NEW set's quorum.
func TestPoAIHost_Rotation31(t *testing.T) {
	sender, _ := headPinFixtures()
	gspec := poaiGenesis(t, aiBody(t, "native", 0), sender)
	p := poai.Default(poaiEra0)
	rec := poaiRecord(p)
	_, oldKeys := poaiKeys(t)
	pubs, newKeys := poaiNextSet(32)

	anchor := poai.AnchorAttestation{ChainID: poaiChain, Generation: 1, AnchorDigest: [32]byte{0xD1}, SeqFloor: 1}
	handoff := func(n int, thr uint32, corona []byte) []byte {
		h := poai.AttesterHandoff{ChainID: poaiChain, Generation: 2, Threshold: thr, KeyEra: 1, Attesters: pubs[:n], CoronaKey: corona}
		return poaiCall(0x0e000000, poaiEnvelopeG(t, h.Marshal(), 1, oldKeys, 3))
	}
	const handoffGas = 9_000_000
	bad := [][]byte{
		handoff(32, poai.Quorum(32), nil),       // over MaxAttesters
		handoff(31, poai.Quorum(31)-1, nil),     // below quorum
		handoff(31, 32, nil),                    // above n
		handoff(31, poai.Quorum(31), []byte{1}), // Corona key rides a handoff
	}
	good := handoff(31, poai.Quorum(31), nil)
	require.EqualValues(t, 21, poai.Quorum(31))

	mintWith := func(gen uint32, keys []*mldsa65.PrivateKey, n int) []byte {
		return poaiCall(poaiMintSel, poaiEnvelopeG(t, rec.Marshal(), gen, keys, n))
	}
	txs := [][]byte{poaiCall(poaiAnchSel, poaiEnvelope(t, anchor.Marshal(), 3))}
	txs = append(txs, bad...)
	txs = append(txs, good,
		mintWith(1, oldKeys, 3),  // old set after rotation: refused
		mintWith(2, newKeys, 20), // new set, below its quorum: refused
		mintWith(2, newKeys, 21)) // new set at quorum: credited
	want := []bool{true, false, false, false, false, true, false, false, true}
	require.Len(t, txs, len(want))

	k, _ := crypto.HexToECDSA(senderHexKey)
	signer := types.NewLondonSigner(new(big.Int).SetUint64(poaiChain))
	_, chain, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), len(txs), 10, func(i int, gen *BlockGen) {
		sender, _ := headPinFixtures()
		gas := uint64(poaiTxGas)
		if i >= 1 && i <= 5 {
			gas = handoffGas
		}
		tx, err := types.SignTx(types.NewTransaction(gen.TxNonce(sender), poaiAddr, big.NewInt(0), gas,
			big.NewInt(poaiGasPx), txs[i]), signer, k)
		require.NoError(t, err)
		gen.AddTx(tx)
	})
	require.NoError(t, err)
	for i, w := range want {
		got := receipts[i][0].Status == types.ReceiptStatusSuccessful
		require.Equal(t, w, got, "tx %d", i)
	}

	db := rawdb.NewMemoryDatabase()
	bc, err := createBlockChain(db, headPinConfig(), gspec, common.Hash{})
	require.NoError(t, err)
	defer bc.Stop()
	for _, b := range chain {
		require.NoError(t, insertAccept(t, bc, b))
	}
	sdb, err := bc.StateAt(bc.CurrentHeader().Root)
	require.NoError(t, err)
	user, provider := poai.Split(&rec.Gross, &p)
	require.Equal(t, user, *sdb.GetBalance(common.Address(rec.User)))
	require.Equal(t, provider, *sdb.GetBalance(common.Address(rec.Provider)))
}

// poaiSeq runs one transaction per block from the funded sender and returns the receipts and chain.
func poaiSeq(t *testing.T, gspec *Genesis, txs [][]byte) ([]types.Receipts, []*types.Block) {
	to := make([]common.Address, len(txs))
	for i := range to {
		to[i] = poaiAddr
	}
	return poaiSeqTo(t, gspec, to, txs)
}

// poaiSeqTo is poaiSeq with a destination per transaction.
func poaiSeqTo(t *testing.T, gspec *Genesis, to []common.Address, txs [][]byte) ([]types.Receipts, []*types.Block) {
	k, _ := crypto.HexToECDSA(senderHexKey)
	from := make([]*ecdsa.PrivateKey, len(txs))
	for i := range from {
		from[i] = k
	}
	return poaiSeqAs(t, gspec, from, to, txs)
}

// poaiSeqAs is poaiSeqTo with a signer per transaction; the caller of a claimReplay
// must be its recipient.
func poaiSeqAs(t *testing.T, gspec *Genesis, from []*ecdsa.PrivateKey, to []common.Address, txs [][]byte) ([]types.Receipts, []*types.Block) {
	signer := types.NewLondonSigner(new(big.Int).SetUint64(poaiChain))
	_, chain, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), len(txs), 10, func(i int, gen *BlockGen) {
		k := from[i]
		sender := common.Address(crypto.PubkeyToAddress(k.PublicKey))
		tx, err := types.SignTx(types.NewTransaction(gen.TxNonce(sender), to[i], big.NewInt(0), poaiTxGas,
			big.NewInt(poaiGasPx), txs[i]), signer, k)
		require.NoError(t, err)
		gen.AddTx(tx)
	})
	require.NoError(t, err)
	return receipts, chain
}

func poaiHash2(a, b [32]byte) [32]byte {
	if string(a[:]) > string(b[:]) {
		a, b = b, a
	}
	return [32]byte(crypto.Keccak256(a[:], b[:]))
}

// poaiBalance reads an account's credit: the native coin, or the token's balance slot.
func poaiBalance(sdb interface {
	GetBalance(common.Address) *uint256.Int
	GetState(common.Address, common.Hash) common.Hash
}, asset string, a common.Address) uint256.Int {
	if asset == "native" {
		return *sdb.GetBalance(a)
	}
	var pre [64]byte
	copy(pre[12:], a[:])
	var v uint256.Int
	v.SetBytes(sdb.GetState(common.HexToAddress(poaiToken), common.BytesToHash(crypto.Keccak256(pre[:]))).Bytes())
	return v
}

// claimReplay is retired: the historic replay is credited in genesis state, so every call to the selector
// is refused with ErrReplayInGenesis after the 200,000-gas charge and changes nothing. Checked through the
// real EVM, for a well-formed claim, a claim the old rules refused, malformed input, a stranger as caller,
// and a read-only call; and through a real block, where the same call fails and credits nothing.
func TestPoAIHost_ClaimReplayRetired(t *testing.T) {
	for _, asset := range []string{"native", "erc20"} {
		t.Run(asset, func(t *testing.T) {
			sender, _ := headPinFixtures()
			gspec := poaiGenesis(t, aiBody(t, asset, 0), sender)
			rk, err := crypto.HexToECDSA(fmt.Sprintf("%064x", 0xC0FFEE))
			require.NoError(t, err)
			recipient := common.Address(crypto.PubkeyToAddress(rk.PublicKey))
			start := new(big.Int).Mul(big.NewInt(1_000), big.NewInt(1e18))
			gspec.Alloc[recipient] = types.Account{Balance: new(big.Int).Set(start)}

			var key [32]byte
			copy(key[12:], recipient[:])
			amount := uint256.NewInt(100)
			leaf := poai.ClaimLeaf(key, amount)
			att := poai.AnchorAttestation{ChainID: poaiChain, Generation: 1, AnchorDigest: [32]byte{0xD1}, SeqFloor: 1,
				Era: 0, ReplayEpochs: 85, ClaimsRoot: leaf, Cumulative: *uint256.NewInt(100)}
			a32 := amount.Bytes32()
			wellFormed := append(append([]byte{}, key[:]...), a32[:]...) // a one-leaf tree: no proof hashes
			senderKey, _ := crypto.HexToECDSA(senderHexKey)
			steps := []struct {
				from *ecdsa.PrivateKey
				data []byte
			}{
				{senderKey, poaiCall(poaiAnchSel, poaiEnvelope(t, att.Marshal(), 3))},
				{rk, poaiCall(0x0f000000, wellFormed)},        // what the anchor's own root would have credited
				{rk, poaiCall(0x0f000000, wellFormed)},        // a second time
				{senderKey, poaiCall(0x0f000000, wellFormed)}, // a stranger
				{rk, poaiCall(0x0f000000, nil)},               // the selector alone
				{rk, poaiCall(0x0f000000, make([]byte, 65))},  // malformed length
			}
			var from []*ecdsa.PrivateKey
			var to []common.Address
			var data [][]byte
			for _, st := range steps {
				from, to, data = append(from, st.from), append(to, poaiAddr), append(data, st.data)
			}
			receipts, chain := poaiSeqAs(t, gspec, from, to, data)
			require.Equal(t, types.ReceiptStatusSuccessful, receipts[0][0].Status, "the anchor itself still applies")
			fee := new(big.Int)
			for i := 1; i < len(steps); i++ {
				require.Equal(t, types.ReceiptStatusFailed, receipts[i][0].Status, "claimReplay call %d is refused", i)
				if steps[i].from == rk {
					fee.Add(fee, new(big.Int).Mul(new(big.Int).SetUint64(receipts[i][0].GasUsed), big.NewInt(poaiGasPx)))
				}
			}

			bc, err := createBlockChain(rawdb.NewMemoryDatabase(), headPinConfig(), gspec, common.Hash{})
			require.NoError(t, err)
			defer bc.Stop()
			for _, b := range chain {
				require.NoError(t, insertAccept(t, bc, b))
			}
			head := bc.CurrentHeader()
			sdb, err := bc.StateAt(head.Root)
			require.NoError(t, err)
			got := poaiBalance(sdb, asset, recipient)
			want := new(big.Int)
			if asset == "native" { // credited nothing: the start balance less the gas the recipient paid
				want.Add(start, new(big.Int).Neg(fee))
			}
			require.Equal(t, uint256.MustFromBig(want), &got, "no replay credit")

			// The refusal itself, straight from the EVM: the error, the 200,000-gas charge, no state change.
			call := func(readOnly bool, caller common.Address, input []byte, gas uint64) error {
				st, err := bc.StateAt(head.Root)
				require.NoError(t, err)
				before := st.IntermediateRoot(false)
				evm := vm.NewEVM(NewEVMBlockContext(head, bc, nil), st, bc.Config(), vm.Config{})
				if readOnly {
					_, _, err = evm.StaticCall(caller, poaiAddr, poaiCall(0x0f000000, input), gas)
				} else {
					_, _, err = evm.Call(caller, poaiAddr, poaiCall(0x0f000000, input), gas, new(uint256.Int))
				}
				require.Equal(t, before, st.IntermediateRoot(false), "a refused claimReplay changes nothing")
				return err
			}
			for name, in := range map[string][]byte{"well-formed": wellFormed, "empty": nil, "malformed": make([]byte, 65)} {
				require.ErrorIs(t, call(false, recipient, in, ai.GasReplay), ai.ErrReplayInGenesis, name)
				require.ErrorIs(t, call(false, sender, in, ai.GasReplay), ai.ErrReplayInGenesis, name+" by a stranger")
				require.ErrorIs(t, call(true, recipient, in, ai.GasReplay), ai.ErrReplayInGenesis, name+" read-only")
			}
			require.ErrorIs(t, call(false, recipient, wellFormed, ai.GasReplay-1), ai.ErrOutOfGas, "one gas short of the charge")
			require.Equal(t, uint64(200_000), ai.GasReplay)
		})
	}
}

// A mint for an epoch that has not ended by the era's pinned length is refused, however
// well it is attested; the same record for a closed epoch credits.
func TestPoAIHost_MintBeforeEpochEndRefused(t *testing.T) {
	sender, _ := headPinFixtures()
	gspec := poaiGenesis(t, aiBody(t, "native", 0), sender)
	p := poai.Default(poaiEra0)
	early := poaiRecord(p)
	early.ClaimID = [32]byte{2}
	early.Epoch = 400 // epoch 400 of era 0 ends at start+401 days, after the block time
	early.Seq = 2
	require.Greater(t, poaiEra0+401*86_400, poaiT0+100)
	ok := poaiRecord(p)
	att := poai.AnchorAttestation{ChainID: poaiChain, Generation: 1, AnchorDigest: [32]byte{0xD1}, SeqFloor: 1}
	receipts, _ := poaiSeq(t, gspec, [][]byte{
		poaiCall(poaiAnchSel, poaiEnvelope(t, att.Marshal(), 3)),
		poaiCall(poaiMintSel, poaiEnvelope(t, early.Marshal(), 3)),
		poaiCall(poaiMintSel, poaiEnvelope(t, ok.Marshal(), 3)),
	})
	require.Equal(t, types.ReceiptStatusSuccessful, receipts[0][0].Status)
	require.Equal(t, types.ReceiptStatusFailed, receipts[1][0].Status, "an epoch that has not ended cannot mint")
	require.Equal(t, types.ReceiptStatusSuccessful, receipts[2][0].Status, "a closed epoch mints")
}

// Record v2 carries the fee the A-chain burned. A claim mints only if Fee >= Gross:
// one wei short is refused, the exact fee mints, and an overpaid fee mints.
func TestPoAIHost_MintFee(t *testing.T) {
	sender, _ := headPinFixtures()
	gspec := poaiGenesis(t, aiBody(t, "native", 0), sender)
	p := poai.Default(poaiEra0)
	short := poaiRecord(p)
	require.Len(t, short.Marshal(), 274)
	short.Fee.SubUint64(&short.Gross, 1)
	exact := poaiRecord(p)
	over := poaiRecord(p)
	over.ClaimID, over.Seq, over.User = [32]byte{3}, 2, [20]byte{0xAA, 3}
	over.Fee.AddUint64(&over.Gross, 5)
	over.CumulativeAfter.Add(&exact.Gross, &over.Gross)

	att := poai.AnchorAttestation{ChainID: poaiChain, Generation: 1, AnchorDigest: [32]byte{0xD1}, SeqFloor: 1}
	mint := func(r poai.Record) []byte { return poaiCall(poaiMintSel, poaiEnvelope(t, r.Marshal(), 3)) }
	receipts, chain := poaiSeq(t, gspec, [][]byte{
		poaiCall(poaiAnchSel, poaiEnvelope(t, att.Marshal(), 3)),
		mint(short), mint(exact), mint(over),
	})
	for i, w := range []bool{true, false, true, true} {
		require.Equal(t, w, receipts[i][0].Status == types.ReceiptStatusSuccessful, "tx %d", i)
	}
	db := rawdb.NewMemoryDatabase()
	bc, err := createBlockChain(db, headPinConfig(), gspec, common.Hash{})
	require.NoError(t, err)
	defer bc.Stop()
	for _, b := range chain {
		require.NoError(t, insertAccept(t, bc, b))
	}
	sdb, err := bc.StateAt(bc.CurrentHeader().Root)
	require.NoError(t, err)
	u1, _ := poai.Split(&exact.Gross, &p)
	u3, _ := poai.Split(&over.Gross, &p)
	require.Equal(t, u1, *sdb.GetBalance(common.Address(exact.User)))
	require.Equal(t, u3, *sdb.GetBalance(common.Address(over.User)))
}
