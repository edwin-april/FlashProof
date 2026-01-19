;; title: FlashProof
;; version: 1.0.0
;; summary: Flash loan legitimacy scoring system
;; description: Generates legitimacy scores for flash loan users by analyzing
;;              usage patterns and preventing derivative attacks

;; ============================================
;; TRAITS
;; ============================================

;; ============================================
;; CONSTANTS
;; ============================================

;; Error codes
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-USER-NOT-FOUND (err u101))
(define-constant ERR-INVALID-SCORE (err u102))
(define-constant ERR-COOLDOWN-ACTIVE (err u103))
(define-constant ERR-SUSPICIOUS-ACTIVITY (err u104))
(define-constant ERR-ALREADY-REGISTERED (err u105))
(define-constant ERR-INVALID-AMOUNT (err u106))
(define-constant ERR-PATTERN-EXISTS (err u107))
(define-constant ERR-PATTERN-NOT-FOUND (err u108))

;; Score thresholds
(define-constant SCORE-MAX u1000)
(define-constant SCORE-MIN u0)
(define-constant SCORE-INITIAL u500)
(define-constant SCORE-TRUSTED-THRESHOLD u750)
(define-constant SCORE-SUSPICIOUS-THRESHOLD u300)

;; Scoring adjustments
(define-constant SCORE-SUCCESSFUL-LOAN u10)
(define-constant SCORE-RAPID-SUCCESSION-PENALTY u50)
(define-constant SCORE-LARGE-AMOUNT-PENALTY u25)
(define-constant SCORE-DERIVATIVE-ATTACK-PENALTY u200)
(define-constant SCORE-VERIFIED-BONUS u100)

;; Time constants (in blocks)
(define-constant COOLDOWN-BLOCKS u6) ;; ~1 hour at 10 min/block
(define-constant RAPID-SUCCESSION-THRESHOLD u2) ;; blocks

;; Amount thresholds (in micro-STX)
(define-constant LARGE-LOAN-THRESHOLD u100000000000) ;; 100,000 STX

;; Contract owner
(define-constant CONTRACT-OWNER tx-sender)

;; ============================================
;; DATA VARIABLES
;; ============================================

;; Total registered users
(define-data-var total-users uint u0)

;; Total flash loans processed
(define-data-var total-loans-processed uint u0)

;; Total suspicious activities detected
(define-data-var total-suspicious-detected uint u0)

;; Contract paused state
(define-data-var contract-paused bool false)

;; ============================================
;; DATA MAPS
;; ============================================

;; User profile storing legitimacy data
(define-map user-profiles
    principal
    {
        score: uint,
        total-loans: uint,
        successful-loans: uint,
        last-loan-block: uint,
        registered-at: uint,
        is-verified: bool,
        suspicious-count: uint,
        total-volume: uint
    }
)

;; Loan history for pattern analysis
(define-map loan-history
    { user: principal, loan-id: uint }
    {
        amount: uint,
        block-height: uint,
        was-successful: bool,
        risk-flags: uint
    }
)

;; User loan counter for indexing
(define-map user-loan-counter
    principal
    uint
)

;; Known attack patterns (hash -> pattern data)
(define-map attack-patterns
    (buff 32)
    {
        description: (string-ascii 100),
        severity: uint,
        detected-count: uint,
        is-active: bool
    }
)

;; Authorized verifiers who can mark users as verified
(define-map authorized-verifiers
    principal
    bool
)

;; Whitelist for trusted protocols
(define-map whitelisted-protocols
    principal
    {
        name: (string-ascii 50),
        added-at: uint,
        is-active: bool
    }
)

;; ============================================
;; PRIVATE FUNCTIONS
;; ============================================

;; Check if caller is contract owner
(define-private (is-contract-owner)
    (is-eq tx-sender CONTRACT-OWNER)
)

;; Check if caller is authorized verifier
(define-private (is-authorized-verifier (caller principal))
    (default-to false (map-get? authorized-verifiers caller))
)

;; Calculate adjusted score ensuring bounds
(define-private (adjust-score (current-score uint) (adjustment int) (is-increase bool))
    (if is-increase
        (if (> (+ current-score (to-uint adjustment)) SCORE-MAX)
            SCORE-MAX
            (+ current-score (to-uint adjustment))
        )
        (if (< current-score (to-uint adjustment))
            SCORE-MIN
            (- current-score (to-uint adjustment))
        )
    )
)

;; Check if user is in cooldown period
(define-private (is-in-cooldown (last-block uint))
    (< (- stacks-block-height last-block) COOLDOWN-BLOCKS)
)

;; Check for rapid succession pattern
(define-private (is-rapid-succession (last-block uint))
    (< (- stacks-block-height last-block) RAPID-SUCCESSION-THRESHOLD)
)

;; Calculate risk flags based on loan parameters
(define-private (calculate-risk-flags (amount uint) (user-score uint) (is-rapid bool))
    (let (
        (large-loan-flag (if (>= amount LARGE-LOAN-THRESHOLD) u1 u0))
        (low-score-flag (if (< user-score SCORE-SUSPICIOUS-THRESHOLD) u2 u0))
        (rapid-flag (if is-rapid u4 u0))
    )
        (+ large-loan-flag (+ low-score-flag rapid-flag))
    )
)

;; ============================================
;; PUBLIC FUNCTIONS
;; ============================================

;; Register a new user in the FlashProof system
(define-public (register-user)
    (let (
        (existing-user (map-get? user-profiles tx-sender))
    )
        (asserts! (is-none existing-user) ERR-ALREADY-REGISTERED)
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)

        (map-set user-profiles tx-sender {
            score: SCORE-INITIAL,
            total-loans: u0,
            successful-loans: u0,
            last-loan-block: u0,
            registered-at: stacks-block-height,
            is-verified: false,
            suspicious-count: u0,
            total-volume: u0
        })

        (map-set user-loan-counter tx-sender u0)
        (var-set total-users (+ (var-get total-users) u1))

        (ok true)
    )
)

;; Record a flash loan and update user score
(define-public (record-flash-loan (amount uint) (was-successful bool))
    (let (
        (user-data (unwrap! (map-get? user-profiles tx-sender) ERR-USER-NOT-FOUND))
        (current-score (get score user-data))
        (last-block (get last-loan-block user-data))
        (loan-count (default-to u0 (map-get? user-loan-counter tx-sender)))
        (is-rapid (if (> last-block u0) (is-rapid-succession last-block) false))
        (risk-flags (calculate-risk-flags amount current-score is-rapid))
    )
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        (asserts! (> amount u0) ERR-INVALID-AMOUNT)

        ;; Calculate new score
        (let (
            (score-after-success (if was-successful
                (adjust-score current-score (to-int SCORE-SUCCESSFUL-LOAN) true)
                current-score
            ))
            (score-after-rapid (if is-rapid
                (adjust-score score-after-success (to-int SCORE-RAPID-SUCCESSION-PENALTY) false)
                score-after-success
            ))
            (final-score (if (>= amount LARGE-LOAN-THRESHOLD)
                (adjust-score score-after-rapid (to-int SCORE-LARGE-AMOUNT-PENALTY) false)
                score-after-rapid
            ))
            (new-suspicious-count (if (> risk-flags u0)
                (+ (get suspicious-count user-data) u1)
                (get suspicious-count user-data)
            ))
        )
            ;; Record loan history
            (map-set loan-history
                { user: tx-sender, loan-id: loan-count }
                {
                    amount: amount,
                    block-height: stacks-block-height,
                    was-successful: was-successful,
                    risk-flags: risk-flags
                }
            )

            ;; Update user profile
            (map-set user-profiles tx-sender {
                score: final-score,
                total-loans: (+ (get total-loans user-data) u1),
                successful-loans: (if was-successful
                    (+ (get successful-loans user-data) u1)
                    (get successful-loans user-data)
                ),
                last-loan-block: stacks-block-height,
                registered-at: (get registered-at user-data),
                is-verified: (get is-verified user-data),
                suspicious-count: new-suspicious-count,
                total-volume: (+ (get total-volume user-data) amount)
            })

            ;; Update loan counter
            (map-set user-loan-counter tx-sender (+ loan-count u1))

            ;; Update global stats
            (var-set total-loans-processed (+ (var-get total-loans-processed) u1))
            (if (> risk-flags u0)
                (var-set total-suspicious-detected (+ (var-get total-suspicious-detected) u1))
                true
            )

            (ok { score: final-score, risk-flags: risk-flags })
        )
    )
)

;; Report a derivative attack pattern
(define-public (report-derivative-attack (target principal) (pattern-hash (buff 32)))
    (let (
        (target-data (unwrap! (map-get? user-profiles target) ERR-USER-NOT-FOUND))
        (pattern-data (map-get? attack-patterns pattern-hash))
    )
        (asserts! (not (var-get contract-paused)) ERR-NOT-AUTHORIZED)
        (asserts! (or (is-contract-owner) (is-authorized-verifier tx-sender)) ERR-NOT-AUTHORIZED)

        ;; Apply penalty to target
        (let (
            (new-score (adjust-score (get score target-data) (to-int SCORE-DERIVATIVE-ATTACK-PENALTY) false))
        )
            (map-set user-profiles target (merge target-data {
                score: new-score,
                suspicious-count: (+ (get suspicious-count target-data) u1)
            }))

            ;; Update pattern detection count if pattern exists
            (match pattern-data
                pattern (map-set attack-patterns pattern-hash (merge pattern {
                    detected-count: (+ (get detected-count pattern) u1)
                }))
                true
            )

            (var-set total-suspicious-detected (+ (var-get total-suspicious-detected) u1))

            (ok new-score)
        )
    )
)

;; Verify a user (only authorized verifiers)
(define-public (verify-user (user principal))
    (let (
        (user-data (unwrap! (map-get? user-profiles user) ERR-USER-NOT-FOUND))
    )
        (asserts! (or (is-contract-owner) (is-authorized-verifier tx-sender)) ERR-NOT-AUTHORIZED)

        (let (
            (new-score (adjust-score (get score user-data) (to-int SCORE-VERIFIED-BONUS) true))
        )
            (map-set user-profiles user (merge user-data {
                score: new-score,
                is-verified: true
            }))

            (ok new-score)
        )
    )
)

;; Add an authorized verifier (owner only)
(define-public (add-verifier (verifier principal))
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        (map-set authorized-verifiers verifier true)
        (ok true)
    )
)

;; Remove an authorized verifier (owner only)
(define-public (remove-verifier (verifier principal))
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        (map-set authorized-verifiers verifier false)
        (ok true)
    )
)

;; Register a known attack pattern (owner only)
(define-public (register-attack-pattern (pattern-hash (buff 32)) (description (string-ascii 100)) (severity uint))
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        (asserts! (is-none (map-get? attack-patterns pattern-hash)) ERR-PATTERN-EXISTS)

        (map-set attack-patterns pattern-hash {
            description: description,
            severity: severity,
            detected-count: u0,
            is-active: true
        })

        (ok true)
    )
)

;; Whitelist a protocol (owner only)
(define-public (whitelist-protocol (protocol principal) (name (string-ascii 50)))
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)

        (map-set whitelisted-protocols protocol {
            name: name,
            added-at: stacks-block-height,
            is-active: true
        })

        (ok true)
    )
)

;; Pause/unpause contract (owner only)
(define-public (set-contract-paused (paused bool))
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        (var-set contract-paused paused)
        (ok paused)
    )
)

;; ============================================
;; READ-ONLY FUNCTIONS
;; ============================================

;; Get user's legitimacy score
(define-read-only (get-legitimacy-score (user principal))
    (match (map-get? user-profiles user)
        profile (ok (get score profile))
        ERR-USER-NOT-FOUND
    )
)

;; Get full user profile
(define-read-only (get-user-profile (user principal))
    (map-get? user-profiles user)
)

;; Check if user is trusted (score above threshold)
(define-read-only (is-user-trusted (user principal))
    (match (map-get? user-profiles user)
        profile (>= (get score profile) SCORE-TRUSTED-THRESHOLD)
        false
    )
)

;; Check if user is suspicious (score below threshold)
(define-read-only (is-user-suspicious (user principal))
    (match (map-get? user-profiles user)
        profile (< (get score profile) SCORE-SUSPICIOUS-THRESHOLD)
        false
    )
)

;; Get user's loan history entry
(define-read-only (get-loan-history (user principal) (loan-id uint))
    (map-get? loan-history { user: user, loan-id: loan-id })
)

;; Get user's total loan count
(define-read-only (get-user-loan-count (user principal))
    (default-to u0 (map-get? user-loan-counter user))
)

;; Get attack pattern details
(define-read-only (get-attack-pattern (pattern-hash (buff 32)))
    (map-get? attack-patterns pattern-hash)
)

;; Check if protocol is whitelisted
(define-read-only (is-protocol-whitelisted (protocol principal))
    (match (map-get? whitelisted-protocols protocol)
        data (get is-active data)
        false
    )
)

;; Get global statistics
(define-read-only (get-global-stats)
    {
        total-users: (var-get total-users),
        total-loans-processed: (var-get total-loans-processed),
        total-suspicious-detected: (var-get total-suspicious-detected),
        contract-paused: (var-get contract-paused)
    }
)

;; Get score thresholds
(define-read-only (get-score-thresholds)
    {
        max: SCORE-MAX,
        min: SCORE-MIN,
        initial: SCORE-INITIAL,
        trusted: SCORE-TRUSTED-THRESHOLD,
        suspicious: SCORE-SUSPICIOUS-THRESHOLD
    }
)

;; Check if address is contract owner
(define-read-only (is-owner (address principal))
    (is-eq address CONTRACT-OWNER)
)

;; Check if address is authorized verifier
(define-read-only (is-verifier (address principal))
    (default-to false (map-get? authorized-verifiers address))
)

;; Calculate risk assessment for a potential loan
(define-read-only (assess-loan-risk (user principal) (amount uint))
    (match (map-get? user-profiles user)
        profile
        (let (
            (user-score (get score profile))
            (last-block (get last-loan-block profile))
            (would-be-rapid (if (> last-block u0)
                (< (- stacks-block-height last-block) RAPID-SUCCESSION-THRESHOLD)
                false
            ))
            (risk-flags (calculate-risk-flags amount user-score would-be-rapid))
        )
            (ok {
                current-score: user-score,
                is-trusted: (>= user-score SCORE-TRUSTED-THRESHOLD),
                is-suspicious: (< user-score SCORE-SUSPICIOUS-THRESHOLD),
                risk-flags: risk-flags,
                would-trigger-rapid-penalty: would-be-rapid,
                would-trigger-large-loan-penalty: (>= amount LARGE-LOAN-THRESHOLD)
            })
        )
        ERR-USER-NOT-FOUND
    )
)
