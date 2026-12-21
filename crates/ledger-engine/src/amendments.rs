//! Amendments `feature` knows: every amendment of xrpld 3.5.0
//! (`include/xrpl/protocol/detail/features.macro`, newest first, with
//! `supported` as there; retired ones are supported), then amendments that
//! older xrpld versions knew and 3.5.0 dropped, which Clio 2.8 still lists as
//! not supported. An amendment's ID is SHA-512Half of its name. Update the
//! table with each xrpld release, together with `definitions.json`.

use std::sync::LazyLock;

#[derive(Debug)]
pub(crate) struct Feature {
    pub name: &'static str,
    pub supported: bool,
    pub id: [u8; 32],
    pub hex: String,
}

/// Only the protocol definitions are constant. Enabled IDs always
/// come from the ledger the client asked for.
pub(crate) static FEATURES: LazyLock<[Feature; AMENDMENTS.len()]> = LazyLock::new(|| {
    AMENDMENTS.map(|(name, supported)| {
        let id = witness_core::sha512_half(name.as_bytes());
        Feature {
            name,
            supported,
            id,
            hex: crate::xrpl_json::hex_upper(&id),
        }
    })
});

pub(crate) fn enabled(ids: &[[u8; 32]], name: &str) -> bool {
    FEATURES
        .iter()
        .find(|f| f.name == name)
        .is_some_and(|f| ids.contains(&f.id))
}

/// Name and whether xrpld 3.5.0 supports it.
pub const AMENDMENTS: [(&str, bool); 122] = [
    ("Cosign", false),
    ("SmartEscrow", false),
    ("LendingProtocolV1_2", false),
    ("fixCleanup3_5_0", true),
    ("ConfidentialMPTKeyRotation", false),
    ("fixBatchV1_2", true),
    ("fixCleanup3_4_0", true),
    ("Sponsor", true),
    ("BatchV1_1", true),
    ("LendingProtocolV1_1", true),
    ("ConfidentialTransfer", true),
    ("fixCleanup3_3_0", true),
    ("fixCleanup3_2_0", true),
    ("MPTokensV2", false),
    ("fixCleanup3_1_3", true),
    ("LendingProtocol", true),
    ("PermissionDelegationV1_1", true),
    ("fixDirectoryLimit", true),
    ("fixIncludeKeyletFields", true),
    ("DynamicMPT", true),
    ("fixTokenEscrowV1", true),
    ("fixPriceOracleOrder", true),
    ("fixMPTDeliveredAmount", true),
    ("fixAMMClawbackRounding", true),
    ("TokenEscrow", true),
    ("fixEnforceNFTokenTrustlineV2", true),
    ("fixAMMv1_3", true),
    ("PermissionedDEX", true),
    ("SingleAssetVault", true),
    ("fixPayChanCancelAfter", true),
    ("fixInvalidTxFlags", true),
    ("fixFrozenLPTokenTransfer", true),
    ("DeepFreeze", true),
    ("PermissionedDomains", true),
    ("DynamicNFT", true),
    ("Credentials", true),
    ("AMMClawback", true),
    ("fixAMMv1_2", true),
    ("MPTokensV1", true),
    ("fixNFTokenPageLinks", true),
    ("fixInnerObjTemplate2", true),
    ("fixEnforceNFTokenTrustline", true),
    ("fixReducedOffersV2", true),
    ("NFTokenMintOffer", true),
    ("fixPreviousTxnID", true),
    ("fixEmptyDID", true),
    ("PriceOracle", true),
    ("fixFillOrKill", true),
    ("DID", true),
    ("AMM", true),
    ("XRPFees", true),
    ("fixRemoveNFTokenAutoTrustLine", true),
    ("XChainBridge", true),
    ("fixXChainRewardRounding", true),
    ("fix1201", true),
    ("fix1368", true),
    ("fix1373", true),
    ("fix1512", true),
    ("fix1513", true),
    ("fix1515", true),
    ("fix1523", true),
    ("fix1528", true),
    ("fix1543", true),
    ("fix1571", true),
    ("fix1578", true),
    ("fix1623", true),
    ("fix1781", true),
    ("fixAmendmentMajorityCalc", true),
    ("fixAMMOverflowOffer", true),
    ("fixAMMv1_1", true),
    ("fixCheckThreading", true),
    ("fixDisallowIncomingV1", true),
    ("fixInnerObjTemplate", true),
    ("fixMasterKeyAsRegularKey", true),
    ("fixNonFungibleTokensV1_2", true),
    ("fixNFTokenRemint", true),
    ("fixNFTokenReserve", true),
    ("fixPayChanRecipientOwnerDir", true),
    ("fixQualityUpperBound", true),
    ("fixReducedOffersV1", true),
    ("fixRmSmallIncreasedQOffers", true),
    ("fixSTAmountCanonicalize", true),
    ("fixTakerDryOfferRemoval", true),
    ("fixTrustLinesToSelf", true),
    ("fixUniversalNumber", true),
    ("Checks", true),
    ("CheckCashMakesTrustLine", true),
    ("Clawback", true),
    ("CryptoConditions", true),
    ("CryptoConditionsSuite", true),
    ("DeletableAccounts", true),
    ("DepositAuth", true),
    ("DepositPreauth", true),
    ("DisallowIncoming", true),
    ("Escrow", true),
    ("EnforceInvariants", true),
    ("ExpandedSignerList", true),
    ("FeeEscalation", true),
    ("Flow", true),
    ("FlowCross", true),
    ("FlowSortStrands", true),
    ("HardenedValidations", true),
    ("ImmediateOfferKilled", true),
    ("MultiSign", true),
    ("MultiSignReserve", true),
    ("NegativeUNL", true),
    ("NonFungibleTokensV1_1", true),
    ("PayChan", true),
    ("RequireFullyCanonicalSig", true),
    ("SortedDirectories", true),
    ("TicketBatch", true),
    ("TickSize", true),
    ("TrustSetAuth", true),
    // Dropped before xrpld 3.5.0.
    ("Batch", false),
    ("InvariantsV1_1", false),
    ("NonFungibleTokensV1", false),
    ("OwnerPaysFee", false),
    ("PermissionDelegation", false),
    ("fixBatchInnerSigs", false),
    ("fixDelegateV1_1", false),
    ("fixNFTokenDirV1", false),
    ("fixNFTokenNegOffer", false),
];
