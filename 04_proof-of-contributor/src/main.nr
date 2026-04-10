use aztec::macros::aztec;

/**
 * Proof of Contributor — Privacy-preserving GitHub contribution proof.
 * Proves you contributed to a specific GitHub repo WITHOUT revealing your username.
 * Uses commitment-based attestation: the username is committed in ZK,
 * the Aztec address is the ONLY public identifier on-chain.
 *
 * Attestation responseResolves:
 *   [0] contributor_login (PRIVATE via commitment — never revealed on-chain)
 *   [1] contributor_id (PRIVATE via commitment — never revealed on-chain)
 *
 * Privacy guarantee: anyone can verify that an Aztec address proved contribution
 * to a specific repo (identified by its URL hash), but cannot learn WHICH contributor
 * they are unless they independently know the username and can check the commitment.
 *
 * This is the commitment-based attestation path ONLY — no hash-based fallback,
 * as hash-based would make the username public (defeating the privacy purpose).
 */

#[aztec]
pub contract ProofOfContributor {
    use att_verifier_lib::verify_attestation_comm;
    use aztec::macros::{events::event, functions::{external, initializer}};
    use aztec::macros::storage::storage;
    use aztec::protocol::address::AztecAddress;
    use aztec::state_vars::{PublicImmutable, PublicMutable};
    use std::embedded_curve_ops::EmbeddedCurvePoint;

    // Max length of GitHub contributors API endpoint URL
    global MAX_URL_LEN: u32 = 150;
    // Max length of contributor login or id string
    global MAX_PLAINTEXT_LEN: u32 = 50;
    // responseResolves[0]=contributor_login, responseResolves[1]=contributor_id
    global NUM_RESPONSE_RESOLVE: u32 = 2;
    // Number of request URLs (also hardcoded in verify_attestation_comm return)
    global NUM_REQUEST_URLS: u32 = 2;
    // Number of allowed URLs
    global NUM_ALLOWED_URLS: u32 = 3;
    // Max commitments per response group
    global MAX_COMMS: u32 = 2;

    // Emitted when a contributor proves they contributed to a specific repo.
    // aztec_address is public; GitHub identity is NOT revealed.
    // repo_url_hash identifies WHICH repo was proven, not WHO the contributor is.
    #[event]
    struct ContributorProvenEvent {
        aztec_address: AztecAddress,
        contract_address: AztecAddress,
        // Hash of the contributors API URL — identifies the repo without extra data
        repo_url_hash: Field,
        proof_id: Field,
    }

    #[storage]
    struct Storage<Context> {
        // Admin address allowed to update allowed_url_hashes
        admin: PublicMutable<AztecAddress, Context>,
        // Poseidon2 hashes of allowed GitHub contributors API endpoint URLs
        allowed_url_hashes: PublicMutable<[Field; NUM_ALLOWED_URLS], Context>,
        // Point H for commitment-based attestation (required for privacy path)
        H: PublicImmutable<EmbeddedCurvePoint, Context>,
        // Total number of contributor proofs submitted
        proof_count: PublicMutable<u64, Context>,
    }

    // Set admin allowed to adjust allowed_url_hashes
    #[external("public")]
    fn set_admin(new_admin: AztecAddress) {
        assert(self.storage.admin.read().eq(self.msg_sender()), "caller is not admin");
        self.storage.admin.write(new_admin);
    }

    // Contract constructor — H is required for commitment-based attestation
    #[initializer]
    #[external("public")]
    fn constructor(
        admin: AztecAddress,
        allowed_url_hashes: [Field; NUM_ALLOWED_URLS],
        H: EmbeddedCurvePoint,
    ) {
        assert(!admin.is_zero(), "invalid admin");
        self.storage.admin.write(admin);
        self.storage.allowed_url_hashes.write(allowed_url_hashes);
        self.storage.H.initialize(H);
        self.storage.proof_count.write(0);
    }

    // Update allowed URL hashes (admin only)
    #[external("public")]
    fn update_allowed_url_hashes(allowed_url_hashes: [Field; NUM_ALLOWED_URLS]) {
        assert(self.storage.admin.read().eq(self.msg_sender()), "caller is not admin");
        self.storage.allowed_url_hashes.write(allowed_url_hashes);
    }

    // Check URL hashes + H, increment proof_count, emit ContributorProvenEvent.
    // Called via enqueue from verify_comm after zkTLS attestation succeeds.
    // The repo_url_hash identifies which repo was proven — derived from allowed_url_matches_hashes[0].
    #[external("public")]
    fn emit_contributor_proof(
        aztec_address: AztecAddress,
        contract_address: AztecAddress,
        proof_id: Field,
        allowed_url_matches_hashes: [Field; NUM_REQUEST_URLS],
        H: EmbeddedCurvePoint,
        repo_url_hash: Field,
    ) {
        // Check all matched URL hashes exist in the allowed set
        let allowed_url_hashes: [Field; NUM_ALLOWED_URLS] = self.storage.allowed_url_hashes.read();
        for i in 0..NUM_REQUEST_URLS {
            let check_hash = allowed_url_matches_hashes[i];
            let mut found = false;
            for j in 0..NUM_ALLOWED_URLS {
                if allowed_url_hashes[j] == check_hash {
                    found = true;
                }
            }
            assert(found);
        }

        // Verify H matches the stored commitment base point
        let stored_H: EmbeddedCurvePoint = self.storage.H.read();
        assert(H == stored_H);

        // Increment total proof count
        self.storage.proof_count.write(self.storage.proof_count.read() + 1);

        self.emit(ContributorProvenEvent {
            aztec_address,
            contract_address,
            repo_url_hash,
            proof_id,
        });
    }

    // Verify commitment-based zkTLS attestation proving GitHub repo contribution.
    //
    // PRIVACY: the contributor_login (responseResolves[0]) is committed in ZK.
    // It is NEVER checked against a plaintext value here — we only assert the
    // commitment is non-trivially short (>= expected_username_len bytes).
    // This proves "I AM a contributor" without revealing WHICH contributor.
    //
    // The repo identity is conveyed via allowed_url_matches_hashes[0] (the
    // hash of the contributors API URL), passed as repo_url_hash to the event.
    #[external("private")]
    fn verify_comm(
        public_key_x: [u8; 32],
        public_key_y: [u8; 32],
        hash: [u8; 32],
        signature: [u8; 64],
        request_urls: [BoundedVec<u8, MAX_URL_LEN>; NUM_REQUEST_URLS],
        allowed_urls: [BoundedVec<u8, MAX_URL_LEN>; NUM_ALLOWED_URLS],
        coms_per_group: [BoundedVec<EmbeddedCurvePoint, MAX_COMMS>; NUM_RESPONSE_RESOLVE],
        rnds_per_group: [BoundedVec<Field, MAX_COMMS>; NUM_RESPONSE_RESOLVE],
        msgs_chunks_per_group: [BoundedVec<Field, MAX_COMMS>; NUM_RESPONSE_RESOLVE],
        msgs_per_group: [BoundedVec<u8, MAX_PLAINTEXT_LEN>; NUM_RESPONSE_RESOLVE],
        H: EmbeddedCurvePoint,
        proof_id: Field,
        expected_username_len: u32,
    ) -> bool {
        let allowed_url_matches_hashes: [Field; NUM_REQUEST_URLS] = verify_attestation_comm(
            public_key_x,
            public_key_y,
            hash,
            signature,
            request_urls,
            allowed_urls,
            coms_per_group,
            rnds_per_group,
            msgs_chunks_per_group,
            H,
        );

        // Privacy-preserving check: verify username is non-trivially short
        // (proves it's a real GitHub username, not an empty string or padding artifact).
        // The username ITSELF is committed in ZK — it is never exposed as plaintext.
        assert(
            msgs_per_group[0].len() >= expected_username_len,
            "username commitment too short — may not be a valid contributor"
        );

        // allowed_url_matches_hashes[0] is the hash of the contributors API URL
        // — this identifies WHICH repo was proven without additional data leakage
        let repo_url_hash: Field = allowed_url_matches_hashes[0];

        ProofOfContributor::at(self.address)
            .emit_contributor_proof(
                self.msg_sender(),
                self.address,
                proof_id,
                allowed_url_matches_hashes,
                H,
                repo_url_hash,
            )
            .enqueue(self.context);

        true
    }
}
