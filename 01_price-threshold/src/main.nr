use aztec::macros::aztec;

/**
 * Price Threshold Verifier — Trustless prediction market settlement.
 * Proves an asset price from CoinGecko crossed a threshold using zkTLS attestation.
 * No oracle needed: the price is proven via Primus zkTLS and committed on-chain.
 *
 * Attestation responseResolves:
 *   [0] price string (e.g. "67234.56")
 *   [1] last_updated timestamp
 *
 * Uses hash-based attestation — price values are public at settlement time.
 */

// Parse ASCII price string like "67234.56" into integer cents (6723456).
// Handles up to 2 decimal places; truncates further digits.
fn parse_price_cents(bytes: BoundedVec<u8, 30>) -> u64 {
    let mut integer_part: u64 = 0;
    let mut frac_part: u64 = 0;
    let mut frac_count: u64 = 0;
    let mut past_dot: bool = false;
    for i in 0..30 {
        if i < bytes.len() {
            let b = bytes.storage()[i] as u64;
            if (b >= 48) & (b <= 57) {
                if !past_dot {
                    integer_part = integer_part * 10 + b - 48;
                } else if frac_count < 2 {
                    frac_part = frac_part * 10 + b - 48;
                    frac_count = frac_count + 1;
                }
            } else if b == 46 {
                past_dot = true;
            }
        }
    }
    if !past_dot {
        integer_part * 100
    } else if frac_count == 0 {
        integer_part * 100
    } else if frac_count == 1 {
        integer_part * 100 + frac_part * 10
    } else {
        integer_part * 100 + frac_part
    }
}

#[aztec]
pub contract PriceThresholdVerifier {
    use att_verifier_lib::verify_attestation_hashing;
    use aztec::macros::{events::event, functions::{external, initializer}};
    use aztec::macros::storage::storage;
    use aztec::protocol::address::AztecAddress;
    use aztec::state_vars::PublicMutable;

    // Max length of CoinGecko price endpoint URL
    global MAX_URL_LEN: u32 = 200;
    // Max length of price string (e.g. "67234.56")
    global MAX_PLAINTEXT_LEN: u32 = 30;
    // responseResolves[0]=price, responseResolves[1]=last_updated
    global NUM_RESPONSE_RESOLVE: u32 = 2;
    // Hardcoded for hash-based attestation
    global NUM_REQUEST_URLS: u32 = 2;
    // Hardcoded for hash-based attestation
    global NUM_ALLOWED_URLS: u32 = 3;

    #[event]
    struct SettlementEvent {
        settler: AztecAddress,
        contract_address: AztecAddress,
        price_cents: u64,
        threshold_cents: u64,
        above_threshold: bool,
        id: Field,
    }

    #[storage]
    struct Storage<Context> {
        // Admin address allowed to adjust settings before settlement
        admin: PublicMutable<AztecAddress, Context>,
        // Poseidon2 hashes of allowed CoinGecko price endpoint URLs
        allowed_url_hashes: PublicMutable<[Field; NUM_ALLOWED_URLS], Context>,
        // Settlement price threshold in cents (e.g. 6723456 = $67,234.56)
        threshold_cents: PublicMutable<u64, Context>,
        // If true: settle when price > threshold; if false: when price < threshold
        require_above: PublicMutable<bool, Context>,
        // Whether the market has been settled (can only settle once)
        settled: PublicMutable<bool, Context>,
    }

    // Set admin allowed to adjust allowed_url_hashes and threshold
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
        threshold_cents: u64,
        require_above: bool,
    ) {
        assert(!admin.is_zero(), "invalid admin");
        self.storage.admin.write(admin);
        self.storage.allowed_url_hashes.write(allowed_url_hashes);
        self.storage.threshold_cents.write(threshold_cents);
        self.storage.require_above.write(require_above);
        self.storage.settled.write(false);
    }

    // Update allowed URL hashes (admin only)
    #[external("public")]
    fn update_allowed_url_hashes(allowed_url_hashes: [Field; NUM_ALLOWED_URLS]) {
        assert(self.storage.admin.read().eq(self.msg_sender()), "caller is not admin");
        self.storage.allowed_url_hashes.write(allowed_url_hashes);
    }

    // Update price threshold and direction (admin only, only before settlement)
    #[external("public")]
    fn update_threshold(new_threshold_cents: u64, require_above: bool) {
        assert(self.storage.admin.read().eq(self.msg_sender()), "caller is not admin");
        assert(!self.storage.settled.read(), "market already settled");
        self.storage.threshold_cents.write(new_threshold_cents);
        self.storage.require_above.write(require_above);
    }

    // Check URL hashes, record settlement price vs threshold, mark settled, emit event.
    // Called via enqueue from verify_hash after zkTLS attestation succeeds.
    // The above_threshold field in the event captures the settlement outcome.
    #[external("public")]
    fn settle_with_price(
        settler: AztecAddress,
        contract_address: AztecAddress,
        id: Field,
        allowed_url_matches_hashes: [Field; NUM_REQUEST_URLS],
        price_cents: u64,
    ) {
        // Check all matched URL hashes are in the allowed set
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

        // Market can only be settled once
        assert(!self.storage.settled.read(), "market already settled");

        let threshold: u64 = self.storage.threshold_cents.read();
        let require_above: bool = self.storage.require_above.read();

        // Determine whether price crossed the threshold in the configured direction
        let above_threshold: bool = price_cents > threshold;

        // Validate the price moved in the required direction
        if require_above {
            assert(above_threshold, "price did not exceed threshold");
        } else {
            assert(!above_threshold, "price did not fall below threshold");
        }

        // Mark market as settled — no further settlements possible
        self.storage.settled.write(true);

        self.emit(SettlementEvent {
            settler,
            contract_address,
            price_cents,
            threshold_cents: threshold,
            above_threshold,
            id,
        });
    }

    // Verify hashing-based zkTLS attestation from CoinGecko, parse the attested price,
    // and enqueue the public settlement function.
    // contents[0] = price string (e.g. "67234.56"), contents[1] = last_updated timestamp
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

        // Parse price string from contents[0] into u64 cents
        // e.g. "67234.56" -> 6723456 (representing $67,234.56)
        let price_cents: u64 = parse_price_cents(contents[0]);

        PriceThresholdVerifier::at(self.address)
            .settle_with_price(
                self.msg_sender(),
                self.address,
                id,
                allowed_url_matches_hashes,
                price_cents,
            )
            .enqueue(self.context);

        true
    }
}
