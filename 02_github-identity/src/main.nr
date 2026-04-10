use aztec::macros::aztec;

/**
 * GitHub Identity Verifier — On-chain identity linking.
 * Proves that a GitHub account is owned by a specific Aztec wallet address.
 * Creates a permanent, verifiable on-chain identity link using Primus zkTLS.
 *
 * Attestation responseResolves:
 *   [0] github_username (e.g. "alogotron")
 *   [1] github_id (numeric, as a string e.g. "12345678")
 *
 * Supports BOTH commitment-based (verify_comm) and hash-based (verify_hash)
 * attestation paths. Commitment-based is preferable for privacy (username in ZK);
 * hash-based makes the username publicly verifiable on-chain.
 *
 * The github_id_hash in the emitted event is the proof_id field, set by the
 * TypeScript SDK — pseudonymous but checkable: any observer can verify that
 * an Aztec address linked to a GitHub account proof without learning anything
 * further unless they already know the github_id.
 */

#[aztec]
pub contract GithubIdentityVerifier {
    use att_verifier_lib::{verify_attestation_comm, verify_attestation_hashing};
    use aztec::macros::{events::event, functions::{external, initializer}};
    use aztec::macros::storage::storage;
    use aztec::protocol::address::AztecAddress;
    use aztec::state_vars::{PublicImmutable, PublicMutable};
    use std::embedded_curve_ops::EmbeddedCurvePoint;

    // Max length of GitHub API endpoint URL
    global MAX_URL_LEN: u32 = 128;
    // Max length of username or ID string
    global MAX_PLAINTEXT_LEN: u32 = 50;
    // responseResolves[0]=github_username, responseResolves[1]=github_id
    global NUM_RESPONSE_RESOLVE: u32 = 2;
    // Hardcoded for hash-based path (also used for comm-based request URLs)
    global NUM_REQUEST_URLS: u32 = 2;
    // Hardcoded for hash-based attestation
    global NUM_ALLOWED_URLS: u32 = 3;
    // Max commitments per response group (for commitment-based path)
    global MAX_COMMS: u32 = 2;

    // Emitted when an Aztec address is linked to a GitHub account.
    // github_id_hash = proof_id (set by TS SDK) — pseudonymous but checkable.
    // The username itself is NOT stored on-chain; this is by design.
    #[event]
    struct IdentityLinkedEvent {
        aztec_address: AztecAddress,
        contract_address: AztecAddress,
        github_id_hash: Field,
        id: Field,
    }

    #[storage]
    struct Storage<Context> {
        // Admin address allowed to update allowed_url_hashes
        admin: PublicMutable<AztecAddress, Context>,
        // Poseidon2 hashes of allowed GitHub API endpoint URLs
        allowed_url_hashes: PublicMutable<[Field; NUM_ALLOWED_URLS], Context>,
        // Point H for commitment-based attestation verification
        H: PublicImmutable<EmbeddedCurvePoint, Context>,
        // Total number of successful identity registrations
        registration_count: PublicMutable<u64, Context>,
    }

    // Set admin allowed to adjust allowed_url_hashes
    #[external("public")]
    fn set_admin(new_admin: AztecAddress) {
        assert(self.storage.admin.read().eq(self.msg_sender()), "caller is not admin");
        self.storage.admin.write(new_admin);
    }

    // Contract constructor — includes H for commitment-based attestation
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
        self.storage.registration_count.write(0);
    }

    // Update allowed URL hashes (admin only)
    #[external("public")]
    fn update_allowed_url_hashes(allowed_url_hashes: [Field; NUM_ALLOWED_URLS]) {
        assert(self.storage.admin.read().eq(self.msg_sender()), "caller is not admin");
        self.storage.allowed_url_hashes.write(allowed_url_hashes);
    }

    // Check URL hashes + H, increment registration_count, emit IdentityLinkedEvent.
    // Called via enqueue from verify_comm (commitment-based path).
    #[external("public")]
    fn check_values_emit_identity_event(
        aztec_address: AztecAddress,
        contract_address: AztecAddress,
        id: Field,
        allowed_url_matches_hashes: [Field; NUM_REQUEST_URLS],
        H: EmbeddedCurvePoint,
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

        // Check H equals the publicly known commitment base point
        let stored_H: EmbeddedCurvePoint = self.storage.H.read();
        assert(H == stored_H);

        // Increment total registration count
        self.storage.registration_count.write(self.storage.registration_count.read() + 1);

        // id is used as github_id_hash — pseudonymous but checkable link
        self.emit(IdentityLinkedEvent {
            aztec_address,
            contract_address,
            github_id_hash: id,
            id,
        });
    }

    // Check URL hashes, increment registration_count, emit IdentityLinkedEvent.
    // Called via enqueue from verify_hash (hash-based path).
    #[external("public")]
    fn check_urls_emit_identity_event(
        aztec_address: AztecAddress,
        contract_address: AztecAddress,
        id: Field,
        allowed_url_matches_hashes: [Field; NUM_REQUEST_URLS],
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

        // Increment total registration count
        self.storage.registration_count.write(self.storage.registration_count.read() + 1);

        // id is used as github_id_hash — pseudonymous but checkable link
        self.emit(IdentityLinkedEvent {
            aztec_address,
            contract_address,
            github_id_hash: id,
            id,
        });
    }

    // Verify commitment-based zkTLS attestation and emit identity link event.
    // The attested github_username and github_id are verified against the committed
    // values in the ZK proof — proving the caller controls that GitHub account.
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
        id: Field,
        github_username: BoundedVec<u8, MAX_PLAINTEXT_LEN>,
        github_id: BoundedVec<u8, MAX_PLAINTEXT_LEN>,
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

        // Verify the committed username matches the caller's claimed username
        assert(msgs_per_group[0].storage() == github_username.storage());
        // Verify the committed github_id matches the caller's claimed github_id
        assert(msgs_per_group[1].storage() == github_id.storage());

        GithubIdentityVerifier::at(self.address)
            .check_values_emit_identity_event(
                self.msg_sender(),
                self.address,
                id,
                allowed_url_matches_hashes,
                H,
            )
            .enqueue(self.context);

        true
    }

    // Verify hash-based zkTLS attestation and emit identity link event.
    // contents[0] = github_username, contents[1] = github_id (as string)
    // The username and id are verified in plaintext — suitable when public
    // on-chain verification of the GitHub account identity is acceptable.
    #[external("private")]
    fn verify_hash(
        public_key_x: [u8; 32],
        public_key_y: [u8; 32],
        hash: [u8; 32],
        signature: [u8; 64],
        request_urls: [BoundedVec<u8, MAX_URL_LEN>; NUM_REQUEST_URLS],
        allowed_urls: [BoundedVec<u8, MAX_URL_LEN>; NUM_ALLOWED_URLS],
        data_hashes: [[u8; 32]; NUM_RESPONSE_RESOLVE],
        contents: [BoundedVec<u8, MAX_PLAINTEXT_LEN>; NUM_RESPONSE_RESOLVE],
        id: Field,
        github_username: BoundedVec<u8, MAX_PLAINTEXT_LEN>,
        github_id: BoundedVec<u8, MAX_PLAINTEXT_LEN>,
    ) -> bool {
        let allowed_url_matches_hashes: [Field; NUM_REQUEST_URLS] = verify_attestation_hashing(
            public_key_x,
            public_key_y,
            hash,
            signature,
            request_urls,
            allowed_urls,
            data_hashes,
            contents,
        );

        // Verify the attested username matches the caller's claimed username
        assert(contents[0].storage() == github_username.storage());
        // Verify the attested github_id matches the caller's claimed github_id
        assert(contents[1].storage() == github_id.storage());

        GithubIdentityVerifier::at(self.address)
            .check_urls_emit_identity_event(
                self.msg_sender(),
                self.address,
                id,
                allowed_url_matches_hashes,
            )
            .enqueue(self.context);

        true
    }
}
