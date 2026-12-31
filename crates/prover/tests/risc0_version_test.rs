#![cfg(feature = "risc0")]

use amd_sev_snp_attestation_prover::{Program, RISC0_PROGRAM_VERIFIER};
use risc0_ethereum_contracts::{groth16, selector::Selector};

#[test]
fn risc0_verifier_uses_patched_v3_2_selector() {
    assert_eq!(RISC0_PROGRAM_VERIFIER.version(), "3.2.0");
    assert_eq!(Selector::groth16_latest() as u32, 0x2f34_b762);

    let encoded = groth16::encode([0u8; 256]).expect("groth16 seal encoding should succeed");
    assert_eq!(&encoded[..4], &[0x2f, 0x34, 0xb7, 0x62]);
    assert!(!RISC0_PROGRAM_VERIFIER.program_id().is_zero());
}
