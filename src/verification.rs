use polkadot_sdk::sp_core::{
	ed25519::{Public as PublicEd25519, Signature as SignatureEd25519},
	sr25519::{Public as PublicSr25519, Signature as SignatureSr25519},
};
use polkadot_sdk::sp_io::crypto::{ed25519_verify, sr25519_verify};
use polkadot_sdk::sp_std::vec::Vec;
use prost::Message;

use codec::{Decode, Encode};
use ddc_primitives::{
	ClusterId, EhdCid, EhdEra, NodePubKey, CERE_RAW_CID_LEN, CERE_RAW_CID_PREFIX,
};
use scale_info::TypeInfo;

use super::*;

pub trait Verify {
	type VerificationResult;
	fn verify(&self) -> Self::VerificationResult;
}

impl Verify for proto::signature::SignedResponse {
	type VerificationResult = bool;

	fn verify(&self) -> bool {
		match &self.signature {
			Some(signature) => verify_signed_payload(signature, self.payload.as_slice()),
			None => false,
		}
	}
}

/// Whether `signature` is its signer's ed25519 signature of `payload`, as a
/// `SignedResponse` is checked.
pub(crate) fn verify_signed_payload(
	signature: &proto::signature::Signature,
	payload: &[u8],
) -> bool {
	let sig = match SignatureEd25519::try_from(signature.value.as_slice()) {
		Ok(s) => s,
		Err(e) => {
			log::error!("Failed to parse Ed25519 Signature type {:?}", e);
			return false;
		},
	};

	let pub_key = match PublicEd25519::try_from(signature.signer.as_slice()) {
		Ok(p) => p,
		Err(e) => {
			log::error!("Failed to parse Ed25519 Public key type {:?}", e);
			return false;
		},
	};

	ed25519_verify(&sig, payload, &pub_key)
}

/// Why a sealed document was refused. Each failure has its own reason, so whoever reads the log
/// of an era that cannot proceed sees which check its document failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode, TypeInfo)]
pub enum SealedDocumentRejection {
	NoBuilderSignature,
	SignedByAnotherNode,
	SignatureDoesNotVerify,
	DocumentDoesNotDecode,
	AnotherEraOrCluster,
	NoTotals,
	EnvelopeDoesNotDecode,
}

impl SealedDocumentRejection {
	pub fn reason(&self) -> &'static str {
		match self {
			Self::NoBuilderSignature => "no builder signature",
			Self::SignedByAnotherNode => "signed by another node than the one asked",
			Self::SignatureDoesNotVerify => {
				"builder signature does not verify for this kind, cluster, era and document"
			},
			Self::DocumentDoesNotDecode => "document does not decode",
			Self::AnotherEraOrCluster => "document names another era or cluster",
			Self::NoTotals => "document has no totals",
			Self::EnvelopeDoesNotDecode => "sealed envelope does not decode",
		}
	}
}

/// The raw-piece CID DDC stores bytes at: the raw-piece prefix, then BLAKE3 over the bytes as
/// given.
pub fn raw_piece_cid(bytes: &[u8]) -> [u8; CERE_RAW_CID_LEN] {
	let mut cid = [0; CERE_RAW_CID_LEN];
	let (prefix, digest) = cid.split_at_mut(CERE_RAW_CID_PREFIX.len());
	prefix.copy_from_slice(&CERE_RAW_CID_PREFIX);
	digest.copy_from_slice(blake3::hash(bytes).as_bytes());
	cid
}

/// The tags a seal signs ahead of its cluster, era and document CID, as ddc-dac's
/// `processing.EhdSealTag` and `processing.PhdSealTag`.
pub const EHD_SEAL_TAG: &[u8] = b"ddc-dac/ehd-seal/v1";
pub const PHD_SEAL_TAG: &[u8] = b"ddc-dac/phd-seal/v1";

/// The message a seal signs, as ddc-dac's `processing.SealSigningMessage` builds it: the kind's
/// tag, the cluster, the era and the document's CID, each variable-length field with a 4-byte
/// little-endian length and the era little-endian.
pub fn seal_signing_message(
	tag: &[u8],
	cluster_id: &[u8],
	era: EhdEra,
	document_cid: &[u8],
) -> Vec<u8> {
	let mut message = tag.to_vec();
	message.extend_from_slice(&(cluster_id.len() as u32).to_le_bytes());
	message.extend_from_slice(cluster_id);
	message.extend_from_slice(&era.to_le_bytes());
	message.extend_from_slice(&(document_cid.len() as u32).to_le_bytes());
	message.extend_from_slice(document_cid);
	message
}

/// Opens an era's sealed EHD envelope as the G-Collector sent it. Its address is the raw-piece
/// CID of those envelope bytes, never of a re-encode and never of the document inside: that is
/// the `ehd_cid` the EHD is archived under. The builder signature must be the asked
/// G-Collector's, under the EHD tag, for this cluster and era. The era's root node is rebuilt
/// from the document's totals.
pub fn open_sealed_ehd(
	envelope: &[u8],
	g_collector: &NodePubKey,
	cluster_id: &ClusterId,
	era: EhdEra,
) -> Result<(EhdCid, proto::activity_tree::EhdTreeTraversedNode), SealedDocumentRejection> {
	let sealed = proto::activity_tree::SealedEhd::decode(envelope)
		.map_err(|_| SealedDocumentRejection::EnvelopeDoesNotDecode)?;
	check_builder_signature(
		EHD_SEAL_TAG,
		cluster_id.as_bytes(),
		era,
		&sealed.document,
		sealed.builder_signature.as_ref(),
		g_collector,
	)?;

	let document = proto::activity_tree::Ehd::decode(sealed.document.as_slice())
		.map_err(|_| SealedDocumentRejection::DocumentDoesNotDecode)?;
	if document.era_id != era || document.cluster_id.as_slice() != cluster_id.as_bytes() {
		return Err(SealedDocumentRejection::AnotherEraOrCluster);
	}
	let totals = document.totals.ok_or(SealedDocumentRejection::NoTotals)?;

	Ok((
		raw_piece_cid(envelope),
		proto::activity_tree::EhdTreeTraversedNode {
			era_id: era,
			phd_collectors: totals.phd_collectors,
			customers: totals.customers,
			providers: totals.providers,
			..Default::default()
		},
	))
}

/// Checks a seal's builder signature: it is the asked builder's, over
/// `seal_signing_message(tag, cluster_id, era, raw_piece_cid(document))`.
fn check_builder_signature(
	tag: &[u8],
	cluster_id: &[u8],
	era: EhdEra,
	document: &[u8],
	signature: Option<&proto::signature::Signature>,
	builder: &NodePubKey,
) -> Result<(), SealedDocumentRejection> {
	let signature = signature.ok_or(SealedDocumentRejection::NoBuilderSignature)?;
	let NodePubKey::StoragePubKey(builder) = builder;
	if signature.signer.as_slice() != AsRef::<[u8]>::as_ref(builder) {
		return Err(SealedDocumentRejection::SignedByAnotherNode);
	}
	let message = seal_signing_message(tag, cluster_id, era, &raw_piece_cid(document));
	if !verify_builder_signature(signature, &message) {
		return Err(SealedDocumentRejection::SignatureDoesNotVerify);
	}
	Ok(())
}

fn verify_builder_signature(signature: &proto::signature::Signature, message: &[u8]) -> bool {
	use proto::signature::signature::Algorithm;

	match Algorithm::try_from(signature.algorithm) {
		Ok(Algorithm::Ed25519) => match (
			SignatureEd25519::try_from(signature.value.as_slice()),
			PublicEd25519::try_from(signature.signer.as_slice()),
		) {
			(Ok(value), Ok(signer)) => ed25519_verify(&value, message, &signer),
			_ => false,
		},
		Ok(Algorithm::Sr25519) => match (
			SignatureSr25519::try_from(signature.value.as_slice()),
			PublicSr25519::try_from(signature.signer.as_slice()),
		) {
			(Ok(value), Ok(signer)) => sr25519_verify(&value, message, &signer),
			_ => false,
		},
		Err(_) => false,
	}
}

#[cfg(test)]
mod tests {
	use polkadot_sdk::sp_core::Pair;

	use super::*;

	const SEALED_EHD_CLUSTER: [u8; 20] = [7; 20];
	const SEALED_EHD_ERA: EhdEra = 42;
	const G_COLLECTOR_SEED: [u8; 32] = [1; 32];
	const OTHER_NODE_SEED: [u8; 32] = [2; 32];
	// Field 99, varint 1: a field this build does not know.
	const UNKNOWN_DOCUMENT_FIELD: [u8; 3] = [0x98, 0x06, 0x01];

	fn ehd_totals() -> proto::activity_tree::EhdTreeNode {
		proto::activity_tree::EhdTreeNode {
			phd_collectors: vec![vec![0xaa; 32], vec![0xbb; 32]],
			..Default::default()
		}
	}

	fn ehd_document(era: EhdEra, totals: Option<proto::activity_tree::EhdTreeNode>) -> Vec<u8> {
		proto::activity_tree::Ehd {
			cluster_id: SEALED_EHD_CLUSTER.to_vec(),
			era_id: era,
			totals,
			phd_cids: vec![],
		}
		.encode_to_vec()
	}

	fn g_collector_pair(seed: [u8; 32]) -> polkadot_sdk::sp_core::ed25519::Pair {
		polkadot_sdk::sp_core::ed25519::Pair::from_seed(&seed)
	}

	fn sealed_by(
		seed: [u8; 32],
		document: Vec<u8>,
		signed: &[u8],
	) -> proto::activity_tree::SealedEhd {
		let pair = g_collector_pair(seed);
		proto::activity_tree::SealedEhd {
			document,
			builder_signature: Some(proto::signature::Signature {
				algorithm: proto::signature::signature::Algorithm::Ed25519 as i32,
				signer: pair.public().0.to_vec(),
				value: pair.sign(signed).0.to_vec(),
			}),
		}
	}

	fn seal_message(era: EhdEra, document: &[u8]) -> Vec<u8> {
		seal_signing_message(EHD_SEAL_TAG, &SEALED_EHD_CLUSTER, era, &raw_piece_cid(document))
	}

	fn sealed(document: Vec<u8>) -> proto::activity_tree::SealedEhd {
		let message = seal_message(SEALED_EHD_ERA, &document);
		sealed_by(G_COLLECTOR_SEED, document, &message)
	}

	fn open(
		envelope: &[u8],
	) -> Result<(EhdCid, proto::activity_tree::EhdTreeTraversedNode), SealedDocumentRejection> {
		let g_collector = NodePubKey::StoragePubKey(polkadot_sdk::sp_runtime::AccountId32::from(
			g_collector_pair(G_COLLECTOR_SEED).public().0,
		));
		open_sealed_ehd(
			envelope,
			&g_collector,
			&ClusterId::from(SEALED_EHD_CLUSTER),
			SEALED_EHD_ERA,
		)
	}

	#[test]
	fn a_sealed_ehd_is_addressed_by_its_envelope_bytes_as_received() {
		let document = ehd_document(SEALED_EHD_ERA, Some(ehd_totals()));
		let mut received = sealed(document.clone()).encode_to_vec();
		received.extend_from_slice(&UNKNOWN_DOCUMENT_FIELD);
		let reencoded = proto::activity_tree::SealedEhd::decode(received.as_slice())
			.unwrap()
			.encode_to_vec();
		assert_ne!(reencoded, received);

		let (ehd_cid, ehd) = open(&received).unwrap();

		assert_eq!(ehd_cid, raw_piece_cid(&received));
		assert_ne!(ehd_cid, raw_piece_cid(&reencoded));
		assert_ne!(ehd_cid, raw_piece_cid(&document));
		assert_eq!(ehd_cid[..CERE_RAW_CID_PREFIX.len()], CERE_RAW_CID_PREFIX);
		assert_eq!(ehd.era_id, SEALED_EHD_ERA);
		assert_eq!(ehd.phd_collectors, ehd_totals().phd_collectors);
	}

	#[test]
	fn a_sealed_ehd_whose_envelope_does_not_decode_is_refused_as_such() {
		assert_eq!(open(&[0xff; 8]), Err(SealedDocumentRejection::EnvelopeDoesNotDecode));
	}

	#[test]
	fn a_sealed_ehd_without_a_builder_signature_is_refused_as_such() {
		let unsigned = proto::activity_tree::SealedEhd {
			document: ehd_document(SEALED_EHD_ERA, Some(ehd_totals())),
			builder_signature: None,
		};
		assert_eq!(
			open(&unsigned.encode_to_vec()),
			Err(SealedDocumentRejection::NoBuilderSignature)
		);
	}

	#[test]
	fn a_sealed_ehd_signed_by_another_node_is_refused_as_such() {
		let document = ehd_document(SEALED_EHD_ERA, Some(ehd_totals()));
		let message = seal_message(SEALED_EHD_ERA, &document);
		assert_eq!(
			open(&sealed_by(OTHER_NODE_SEED, document, &message).encode_to_vec()),
			Err(SealedDocumentRejection::SignedByAnotherNode)
		);
	}

	#[test]
	fn a_sealed_ehd_whose_document_changed_after_signing_is_refused_as_such() {
		let signed = ehd_document(SEALED_EHD_ERA, Some(ehd_totals()));
		let mut changed = signed.clone();
		changed.extend_from_slice(&UNKNOWN_DOCUMENT_FIELD);
		assert_eq!(
			open(
				&sealed_by(G_COLLECTOR_SEED, changed, &seal_message(SEALED_EHD_ERA, &signed))
					.encode_to_vec()
			),
			Err(SealedDocumentRejection::SignatureDoesNotVerify)
		);
	}

	#[test]
	fn a_seal_over_the_bare_document_cid_is_refused() {
		let document = ehd_document(SEALED_EHD_ERA, Some(ehd_totals()));
		let cid = raw_piece_cid(&document);
		assert_eq!(
			open(&sealed_by(G_COLLECTOR_SEED, document, &cid).encode_to_vec()),
			Err(SealedDocumentRejection::SignatureDoesNotVerify)
		);
	}

	#[test]
	fn a_seal_under_the_phd_tag_is_refused() {
		let document = ehd_document(SEALED_EHD_ERA, Some(ehd_totals()));
		let message = seal_signing_message(
			PHD_SEAL_TAG,
			&SEALED_EHD_CLUSTER,
			SEALED_EHD_ERA,
			&raw_piece_cid(&document),
		);
		assert_eq!(
			open(&sealed_by(G_COLLECTOR_SEED, document, &message).encode_to_vec()),
			Err(SealedDocumentRejection::SignatureDoesNotVerify)
		);
	}

	#[test]
	fn a_seal_made_for_another_era_or_cluster_is_refused() {
		let document = ehd_document(SEALED_EHD_ERA, Some(ehd_totals()));
		let other_era = seal_message(SEALED_EHD_ERA + 1, &document);
		let other_cluster =
			seal_signing_message(EHD_SEAL_TAG, &[8; 20], SEALED_EHD_ERA, &raw_piece_cid(&document));
		for message in [other_era, other_cluster] {
			assert_eq!(
				open(&sealed_by(G_COLLECTOR_SEED, document.clone(), &message).encode_to_vec()),
				Err(SealedDocumentRejection::SignatureDoesNotVerify)
			);
		}
	}

	#[test]
	fn a_sealed_ehd_whose_document_does_not_decode_is_refused_as_such() {
		assert_eq!(
			open(&sealed(vec![0xff; 8]).encode_to_vec()),
			Err(SealedDocumentRejection::DocumentDoesNotDecode)
		);
	}

	#[test]
	fn a_sealed_ehd_whose_document_names_another_era_is_refused_as_such() {
		assert_eq!(
			open(&sealed(ehd_document(SEALED_EHD_ERA + 1, Some(ehd_totals()))).encode_to_vec()),
			Err(SealedDocumentRejection::AnotherEraOrCluster)
		);
	}

	#[test]
	fn a_sealed_ehd_without_totals_is_refused_as_such() {
		assert_eq!(
			open(&sealed(ehd_document(SEALED_EHD_ERA, None)).encode_to_vec()),
			Err(SealedDocumentRejection::NoTotals)
		);
	}

	#[test]
	fn a_seal_signing_message_matches_ddc_dacs_pinned_encoding() {
		let cluster = [0x0c; 20];
		let mut document_cid = vec![0x01, 0x02, 0x1e, 0x20];
		document_cid.extend_from_slice(&[0x22; 32]);
		assert_eq!(
			hex::encode(seal_signing_message(PHD_SEAL_TAG, &cluster, 1495203, &document_cid)),
			"6464632d6461632f7068642d7365616c2f7631140000000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0ca3d016002400000001021e202222222222222222222222222222222222222222222222222222222222222222"
		);
		assert_eq!(
			hex::encode(seal_signing_message(EHD_SEAL_TAG, &cluster, 1495203, &document_cid)),
			"6464632d6461632f6568642d7365616c2f7631140000000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0ca3d016002400000001021e202222222222222222222222222222222222222222222222222222222222222222"
		);
	}

	#[test]
	fn each_sealed_document_rejection_has_its_own_reason() {
		let reasons = [
			SealedDocumentRejection::NoBuilderSignature,
			SealedDocumentRejection::SignedByAnotherNode,
			SealedDocumentRejection::SignatureDoesNotVerify,
			SealedDocumentRejection::DocumentDoesNotDecode,
			SealedDocumentRejection::AnotherEraOrCluster,
			SealedDocumentRejection::NoTotals,
			SealedDocumentRejection::EnvelopeDoesNotDecode,
		]
		.map(|rejection| rejection.reason());
		let distinct: std::collections::BTreeSet<_> = reasons.iter().collect();
		assert_eq!(distinct.len(), reasons.len());
	}
}
