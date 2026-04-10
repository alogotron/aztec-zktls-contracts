use aztec::macros::aztec;

/**
 * Contributor Gate — zkTLS-based access control.
 * Only verified GitHub users with public_repos >= threshold can pass the gate.
 * Demonstrates privacy-preserving reputation-gated access using Primus zkTLS.
 *
 * Attestation responseResolves:
 *   [0] public_repos count (e.g. "42")
 *   [1] github_id (numeric string — used as unique identifier)
 *
 * Uses hash-based attestation — repo count is acceptable as public information.
 * In production, combine with a private note check in perform_gated_action to
 * prevent replay attacks and ensure each address can only gate-pass once.
 */

// Parse ASCII integer string like "42" into u64.
// Ignores non-digit characters — safe for well-formed numeric strings.
fn parse_uint(bytes: BoundedVec<u8, 20>) -> u64 {
    let mut result: u64 = 0;
    for i in 0..20 {
        if i < bytes.len() {
            let b = bytes.storage()[i] as u64;
            if (b >= 48) & (b <= 57) {
                result = result * 10 + b - 48;
            }
        }
    }
    result
}

#[aztec]
pub contract ContributorGate {
    use att_verifier_lib::verify_attestation_hashing;
    use aztec::macros::{events::event, functions::{external, initializer}};
    use aztec::macros::storage::storage;
    use aztec::protocol::address::AztecAddress;
    use aztec::state_vars::PublicMutable;

    // Max length of GitHub API endpoint URL
    global MAX_URL_LEN: u32 = 128;
    // Max length of public_repos count or github_id string
    global MAX_PLAINTEXT_LEN: u32 = 20;
    // responseResolves[0]=public_repos, responseResolves[1]=github_id
    global NUM_RESPONSE_RESOLVE: u32 = 2;
    // Hardcoded for hash-based attestation
    global NUM_REQUEST_URLS: u32 = 2;
    // Hardcoded for hash-based attestation
    global NUM_ALLOWED_URLS: u32 = 3;

    // Emitted when a contributor passes the minimum-repos gate
    #[event]
    struct ContributorVerifiedEvent {
        aztec_address: AztecAddress,
        contract_address: AztecAddress,
        repos_count: u64,
        id: Field,
    }

    // Emitted when a verified contributor performs the gated action
    #[event]
    struct GatedActionEvent {
        caller: AztecAddress,
        contract_address: AztecAddress,
        action_data: Field,
    }

    #[storage]
    struct Storage<Context> {
        // Admin address allowed to adjust gate parameters
        admin: PublicMutable<AztecAddress, Context>,
        // Poseidon2 hashes of allowed GitHub API endpoint URLs
        allowed_url_hashes: PublicMutable<[Field; NUM_ALLOWED_URLS], Context>,
        // Minimum public_repos count required to pass the gate
        min_repos_required: PublicMutable<u64, Context>,
        // Running total of users that have passed the gate
        verified_count: PublicMutable<u64, Context>,
    }

    // Set admin allowed to adjust gate parameters
    #[external("public")]
    fn set_admin(new_admin: AztecAddress) {
        assert(self.storage.admin.read().eq(self.msg_sender()), "caller is not admin");
        self.storage.admin.write(new_admin);
    }

    // Contract constructor — no H parameter (hash-based attestation only)
    #[initializer]
    #[external("public")]
    fn constructor(
        admin: AztecAddress,
        allowed_url_hashes: [Field; NUM_ALLOWED_URLS],
        min_repos_required: u64,
    ) {
        assert(!admin.is_zero(), "invalid admin");
        self.storage.admin.write(admin);
        self.storage.allowed_url_hashes.write(allowed_url_hashes);
        self.storage.min_repos_required.write(min_repos_required);
        self.storage.verified_count.write(0);
    }

    // Update allowed URL hashes (admin only)
    #[external("public")]
    fn update_allowed_url_hashes(allowed_url_hashes: [Field; NUM_ALLOWED_URLS]) {
        assert(self.storage.admin.read().eq(self.msg_sender()), "caller is not admin");
        self.storage.allowed_url_hashes.write(allowed_url_hashes);
    }

    // Update minimum repos threshold (admin only)
    #[external("public")]
    fn update_min_repos(new_min: u64) {
        assert(self.storage.admin.read().eq(self.msg_sender()), "caller is not admin");
        self.storage.min_repos_required.write(new_min);
    }

    // Check URL hashes, verify repo count meets threshold, increment verified_count, emit event.
    // Called via enqueue from verify_hash after zkTLS attestation succeeds.
    #[external("public")]
    fn register_verified_contributor(
        caller: AztecAddress,
        contract_address: AztecAddress,
        id: Field,
        allowed_url_matches_hashes: [Field; NUM_REQUEST_URLS],
        repos_count: u64,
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

        // Enforce minimum repos threshold
        let min_required: u64 = self.storage.min_repos_required.read();
        assert(repos_count >= min_required, "insufficient public repos");

        // Increment total verified contributor count
        self.storage.verified_count.write(self.storage.verified_count.read() + 1);

        self.emit(ContributorVerifiedEvent {
            aztec_address: caller,
            contract_address,
            repos_count,
            id,
        });
    }

    // Gated action — callable after contributor verification.
    // TODO: in production, check private note proving prior contributor verification
    // to prevent replay attacks and ensure only verified contributors can call this.
    #[external("public")]
    fn perform_gated_action(action_data: Field) {
        self.emit(GatedActionEvent {
            caller: self.msg_sender(),
            contract_address: self.address,
            action_data,
        });
    }

    // Verify hash-based zkTLS attestation from GitHub API, parse the attested
    // public_repos count, and enqueue the public registration function.
    // contents[0] = public_repos count string (e.g. "42")
    // contents[1] = github_id (used as unique identifier in event)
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

        // Parse public_repos count from contents[0], e.g. "42" -> 42
        let repos_count: u64 = parse_uint(contents[0]);

        ContributorGate::at(self.address)
            .register_verified_contributor(
                self.msg_sender(),
                self.address,
                id,
                allowed_url_matches_hashes,
                repos_count,
            )
            .enqueue(self.context);

        true
    }
}
