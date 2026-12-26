#include "config.h"
#include "../signature.h"
#include "../tx.h"
#include "../psbt.h"
#include "../pubkey.h"
#include <assert.h>
#include <ccan/mem/mem.h>
#include <ccan/str/hex/hex.h>
#include <common/setup.h>
#include <common/utils.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Independent vectors from evidence/forkid-v0-04.json. */
static const char *p2wpkh_tx =
	"0200000001653c5c6e96a1421f7fdbfe0af65f1b1d786cd1e1d1f39484c9e6fd96152083f6"
	"0000000000fdffffff01f0b9f50500000000160014e8b5f0dc24240170bbf554f2242e2025aaa697f800000000";
static const char *p2wpkh_prevout =
	"00142fbd32c8dd59ee7c17e66cb6ebea7e9846c3040f";
static const char *p2wpkh_scriptcode =
	"76a9142fbd32c8dd59ee7c17e66cb6ebea7e9846c3040f88ac";
static const char *p2wpkh_digest =
	"66bbf009606511ae5d2c3c153dcaef1ccd512fa6b6e1aadf327ccc979e8c03c9";
static const char *p2wpkh_wrong_amount_digest =
	"180f9c9237c46f995d145741fa0ec2d4c764866aa4c2a4602c9252ed775a5002";
static const char *p2wpkh_sig =
	"3045022100fd292f96ddc555af7d5d9d84536ba75cea9d15faaa1f69a8619a32f812af2a18"
	"022056042611f5c155ceb107645bcae8f1207d6efadeb49d0b84675211e50ce8c15941";
static const char *p2wpkh_pubkey =
	"026a245bf6dc698504c89a20cfded60853152b695336c28063b61c65cbd269e6b4";

static const char *p2wsh_tx =
	"0200000001653c5c6e96a1421f7fdbfe0af65f1b1d786cd1e1d1f39484c9e6fd96152083f6"
	"0100000000fdffffff01f0b9f50500000000160014e8b5f0dc24240170bbf554f2242e2025aaa697f800000000";
static const char *p2wsh_prevout =
	"00203040b60d96a9839a1f10ee44cecd520da79e266887f6ffffa6f8e852cf1b428e";
static const char *p2wsh_scriptcode =
	"5221026a245bf6dc698504c89a20cfded60853152b695336c28063b61c65cbd269e6b4"
	"2103f13ada95103c4537305e691e74e9a4a8dd647e711a95e73cb62dc6018cfd87b852ae";
static const char *p2wsh_digest =
	"e354cdef91dd64526b9d1060348c62a5b7d70b16f43618814d5913b252da599a";

static void check_digest(const char *raw_tx, unsigned int input,
			 const char *prevout, const char *scriptcode,
			 u64 amount, const char *expected)
{
	struct bitcoin_tx *tx;
	struct sha256_double digest;
	u8 *prevout_script, *code, *want;

	tx = bitcoin_tx_from_hex(tmpctx, raw_tx, strlen(raw_tx));
	assert(tx);
	tx->chainparams = chainparams;
	prevout_script = tal_hexdata(tmpctx, prevout, strlen(prevout));
	code = tal_hexdata(tmpctx, scriptcode, strlen(scriptcode));
	want = tal_hexdata(tmpctx, expected, strlen(expected));
	psbt_input_set_wit_utxo(tx->psbt, input, prevout_script,
				amount_sat(amount));
	bitcoin_tx_hash_for_sig(tx, input, code,
				SIGHASH_ALL|SIGHASH_FORKID, &digest);
	if (!memeq(digest.sha.u.u8, sizeof(digest.sha.u.u8),
		   want, tal_bytelen(want))) {
		fprintf(stderr, "digest mismatch: got %s expected %s\n",
			tal_hexstr(tmpctx, digest.sha.u.u8,
				  sizeof(digest.sha.u.u8)), expected);
		abort();
	}
}

int main(int argc, char *argv[])
{
	struct bitcoin_tx *tx;
	struct bitcoin_signature wrong_mode = { .sighash_type = SIGHASH_ALL };
	struct pubkey unused_key, pubkey;
	const struct chainparams bad_forkid = {
		.network_name = "btg-regtest",
		.btg_forkid = 78,
	};
	struct bitcoin_signature sig;
	u8 *sig_bytes;
	struct wally_tx *final_tx;

	common_setup(argv[0]);
	chainparams = chainparams_for_network("btg-regtest");
	assert(chainparams);
	assert(bitcoin_sighash_type_for_chainparams(chainparams)
	       == (SIGHASH_ALL|SIGHASH_FORKID));
	assert(bitcoin_sighash_type_for_chainparams(&bad_forkid) == 0);
	assert(bitcoin_sighash_type_for_chainparams(
		chainparams_for_network("bitcoin")) == SIGHASH_ALL);

	check_digest(p2wpkh_tx, 0, p2wpkh_prevout, p2wpkh_scriptcode,
		     100000000, p2wpkh_digest);
	check_digest(p2wpkh_tx, 0, p2wpkh_prevout, p2wpkh_scriptcode,
		     100000001, p2wpkh_wrong_amount_digest);
	check_digest(p2wsh_tx, 0, p2wsh_prevout, p2wsh_scriptcode,
		     100000000, p2wsh_digest);

	tx = bitcoin_tx_from_hex(tmpctx, p2wpkh_tx, strlen(p2wpkh_tx));
	tx->chainparams = chainparams;
	psbt_input_set_wit_utxo(tx->psbt, 0,
				tal_hexdata(tmpctx, p2wpkh_prevout,
					    strlen(p2wpkh_prevout)),
				amount_sat(100000000));
	sig_bytes = tal_hexdata(tmpctx, p2wpkh_sig, strlen(p2wpkh_sig));
	assert(signature_from_der(sig_bytes, tal_bytelen(sig_bytes), &sig));
	assert(sig.sighash_type == (SIGHASH_ALL|SIGHASH_FORKID));
	assert(pubkey_from_der(tal_hexdata(tmpctx, p2wpkh_pubkey,
					   strlen(p2wpkh_pubkey)),
			       strlen(p2wpkh_pubkey) / 2, &pubkey));
	assert(psbt_input_set_signature(tx->psbt, 0, &pubkey, &sig));
	assert(psbt_finalize(tx->psbt));
	final_tx = psbt_final_tx(tmpctx, tx->psbt);
	assert(final_tx && final_tx->inputs[0].witness);
	assert(final_tx->inputs[0].witness->num_items == 2);
	assert(final_tx->inputs[0].witness->items[0].witness_len > 0);
	assert(final_tx->inputs[0].witness->items[0].witness[
		final_tx->inputs[0].witness->items[0].witness_len - 1] == 0x41);
	u8 *pubkey_bytes = tal_hexdata(tmpctx, p2wpkh_pubkey,
					 strlen(p2wpkh_pubkey));
	assert(memeq(final_tx->inputs[0].witness->items[1].witness,
		     final_tx->inputs[0].witness->items[1].witness_len,
		     pubkey_bytes, PUBKEY_CMPR_LEN));

	tx = bitcoin_tx_from_hex(tmpctx, p2wpkh_tx, strlen(p2wpkh_tx));
	tx->chainparams = chainparams;
	psbt_input_set_wit_utxo(tx->psbt, 0,
				tal_hexdata(tmpctx, p2wpkh_prevout,
					    strlen(p2wpkh_prevout)),
				amount_sat(100000000));
	memset(&unused_key, 0, sizeof(unused_key));
	assert(!check_tx_sig(tx, 0, NULL,
			     tal_hexdata(tmpctx, p2wpkh_scriptcode,
					 strlen(p2wpkh_scriptcode)),
			     &unused_key, &wrong_mode));

	common_shutdown();
	return 0;
}
