;; title: bounty-registry
;; version: 1.0.0
;; summary: Transparent bug bounty platform for security researchers
;; description: Manages bounty programs, vulnerability submissions, severity assessment, and researcher reputation

;; constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-program-not-found (err u101))
(define-constant err-vulnerability-not-found (err u102))
(define-constant err-not-authorized (err u103))
(define-constant err-invalid-severity (err u104))
(define-constant err-already-paid (err u105))
(define-constant err-program-inactive (err u106))
(define-constant err-insufficient-funds (err u107))
(define-constant err-duplicate-submission (err u108))

;; Severity levels
(define-constant severity-critical u5)
(define-constant severity-high u4)
(define-constant severity-medium u3)
(define-constant severity-low u2)
(define-constant severity-informational u1)

;; Vulnerability statuses
(define-constant status-submitted u1)
(define-constant status-under-review u2)
(define-constant status-approved u3)
(define-constant status-rejected u4)
(define-constant status-paid u5)

;; data vars
(define-data-var next-program-id uint u1)
(define-data-var next-vulnerability-id uint u1)
(define-data-var total-bounties-paid uint u0)
(define-data-var platform-fee-percentage uint u5) ;; 5%

;; data maps
;; Bounty programs
(define-map bounty-programs
  { program-id: uint }
  {
    owner: principal,
    name: (string-ascii 128),
    description: (string-ascii 512),
    active: bool,
    created-at: uint,
    total-pool: uint,
    paid-out: uint
  }
)

;; Bounty amounts by severity
(define-map severity-bounties
  { program-id: uint, severity: uint }
  {
    amount: uint
  }
)

;; Vulnerability submissions
(define-map vulnerabilities
  { vulnerability-id: uint }
  {
    program-id: uint,
    researcher: principal,
    title: (string-ascii 128),
    description-hash: (buff 32),
    severity: uint,
    status: uint,
    submitted-at: uint,
    reviewed-at: uint,
    bounty-amount: uint,
    paid: bool
  }
)

;; Researcher reputation
(define-map researcher-stats
  { researcher: principal }
  {
    total-submissions: uint,
    accepted-submissions: uint,
    total-earned: uint,
    reputation-score: uint
  }
)

;; Program submissions tracking
(define-map program-submissions
  { program-id: uint, researcher: principal }
  {
    submission-count: uint,
    last-submission: uint
  }
)

;; Disclosure timeline
(define-map disclosure-timeline
  { vulnerability-id: uint }
  {
    disclosure-date: uint,
    public: bool,
    fix-confirmed: bool
  }
)

;; public functions

;; Create a new bug bounty program
(define-public (create-program
  (name (string-ascii 128))
  (description (string-ascii 512))
  (initial-pool uint)
)
  (let
    (
      (program-id (var-get next-program-id))
      (caller tx-sender)
    )
    ;; Transfer initial pool to contract
    (try! (stx-transfer? initial-pool caller (as-contract tx-sender)))
    
    ;; Create program
    (map-set bounty-programs
      { program-id: program-id }
      {
        owner: caller,
        name: name,
        description: description,
        active: true,
        created-at: stacks-block-height,
        total-pool: initial-pool,
        paid-out: u0
      }
    )
    
    (var-set next-program-id (+ program-id u1))
    (ok program-id)
  )
)

;; Set bounty amount for severity level
(define-public (set-severity-bounty
  (program-id uint)
  (severity uint)
  (amount uint)
)
  (let
    (
      (program (unwrap! (map-get? bounty-programs { program-id: program-id }) err-program-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq (get owner program) caller) err-not-authorized)
    (asserts! (<= severity severity-critical) err-invalid-severity)
    (asserts! (>= severity severity-informational) err-invalid-severity)
    
    (map-set severity-bounties
      { program-id: program-id, severity: severity }
      { amount: amount }
    )
    
    (ok true)
  )
)

;; Submit a vulnerability
(define-public (submit-vulnerability
  (program-id uint)
  (title (string-ascii 128))
  (description-hash (buff 32))
  (severity uint)
)
  (let
    (
      (program (unwrap! (map-get? bounty-programs { program-id: program-id }) err-program-not-found))
      (vulnerability-id (var-get next-vulnerability-id))
      (caller tx-sender)
      (bounty-config (map-get? severity-bounties { program-id: program-id, severity: severity }))
    )
    (asserts! (get active program) err-program-inactive)
    (asserts! (<= severity severity-critical) err-invalid-severity)
    (asserts! (>= severity severity-informational) err-invalid-severity)
    
    ;; Record submission
    (map-set vulnerabilities
      { vulnerability-id: vulnerability-id }
      {
        program-id: program-id,
        researcher: caller,
        title: title,
        description-hash: description-hash,
        severity: severity,
        status: status-submitted,
        submitted-at: stacks-block-height,
        reviewed-at: u0,
        bounty-amount: (default-to u0 (get amount bounty-config)),
        paid: false
      }
    )
    
    ;; Update researcher stats
    (update-researcher-submissions caller)
    
    ;; Track program submissions
    (update-program-submission program-id caller)
    
    (var-set next-vulnerability-id (+ vulnerability-id u1))
    (ok vulnerability-id)
  )
)

;; Assess and approve vulnerability
(define-public (assess-vulnerability
  (vulnerability-id uint)
  (new-severity uint)
  (approve bool)
)
  (let
    (
      (vuln (unwrap! (map-get? vulnerabilities { vulnerability-id: vulnerability-id }) err-vulnerability-not-found))
      (program (unwrap! (map-get? bounty-programs { program-id: (get program-id vuln) }) err-program-not-found))
      (caller tx-sender)
      (bounty-config (map-get? severity-bounties { program-id: (get program-id vuln), severity: new-severity }))
      (new-status (if approve status-approved status-rejected))
    )
    (asserts! (is-eq (get owner program) caller) err-not-authorized)
    (asserts! (<= new-severity severity-critical) err-invalid-severity)
    
    (map-set vulnerabilities
      { vulnerability-id: vulnerability-id }
      (merge vuln {
        severity: new-severity,
        status: new-status,
        reviewed-at: stacks-block-height,
        bounty-amount: (if approve
          (default-to u0 (get amount bounty-config))
          u0
        )
      })
    )
    
    (ok true)
  )
)

;; Pay bounty to researcher
(define-public (pay-bounty (vulnerability-id uint))
  (let
    (
      (vuln (unwrap! (map-get? vulnerabilities { vulnerability-id: vulnerability-id }) err-vulnerability-not-found))
      (program (unwrap! (map-get? bounty-programs { program-id: (get program-id vuln) }) err-program-not-found))
      (caller tx-sender)
      (bounty-amount (get bounty-amount vuln))
      (platform-fee (/ (* bounty-amount (var-get platform-fee-percentage)) u100))
      (researcher-payment (- bounty-amount platform-fee))
    )
    (asserts! (is-eq (get owner program) caller) err-not-authorized)
    (asserts! (is-eq (get status vuln) status-approved) err-not-authorized)
    (asserts! (not (get paid vuln)) err-already-paid)
    (asserts! (>= (get total-pool program) bounty-amount) err-insufficient-funds)
    
    ;; Transfer bounty to researcher
    (try! (as-contract (stx-transfer? researcher-payment tx-sender (get researcher vuln))))
    
    ;; Transfer platform fee to contract owner
    (try! (as-contract (stx-transfer? platform-fee tx-sender contract-owner)))
    
    ;; Update vulnerability status
    (map-set vulnerabilities
      { vulnerability-id: vulnerability-id }
      (merge vuln {
        status: status-paid,
        paid: true
      })
    )
    
    ;; Update program
    (map-set bounty-programs
      { program-id: (get program-id vuln) }
      (merge program {
        paid-out: (+ (get paid-out program) bounty-amount)
      })
    )
    
    ;; Update researcher earnings
    (update-researcher-earnings (get researcher vuln) researcher-payment)
    
    ;; Update totals
    (var-set total-bounties-paid (+ (var-get total-bounties-paid) bounty-amount))
    
    (ok true)
  )
)

;; Add funds to program
(define-public (add-program-funds (program-id uint) (amount uint))
  (let
    (
      (program (unwrap! (map-get? bounty-programs { program-id: program-id }) err-program-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq (get owner program) caller) err-not-authorized)
    
    (try! (stx-transfer? amount caller (as-contract tx-sender)))
    
    (map-set bounty-programs
      { program-id: program-id }
      (merge program {
        total-pool: (+ (get total-pool program) amount)
      })
    )
    
    (ok true)
  )
)

;; Toggle program active status
(define-public (toggle-program-status (program-id uint))
  (let
    (
      (program (unwrap! (map-get? bounty-programs { program-id: program-id }) err-program-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq (get owner program) caller) err-not-authorized)
    
    (map-set bounty-programs
      { program-id: program-id }
      (merge program { active: (not (get active program)) })
    )
    
    (ok true)
  )
)

;; Set disclosure timeline
(define-public (set-disclosure
  (vulnerability-id uint)
  (disclosure-date uint)
  (fix-confirmed bool)
)
  (let
    (
      (vuln (unwrap! (map-get? vulnerabilities { vulnerability-id: vulnerability-id }) err-vulnerability-not-found))
      (program (unwrap! (map-get? bounty-programs { program-id: (get program-id vuln) }) err-program-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq (get owner program) caller) err-not-authorized)
    
    (map-set disclosure-timeline
      { vulnerability-id: vulnerability-id }
      {
        disclosure-date: disclosure-date,
        public: false,
        fix-confirmed: fix-confirmed
      }
    )
    
    (ok true)
  )
)

;; read only functions

;; Get program info
(define-read-only (get-program-info (program-id uint))
  (ok (map-get? bounty-programs { program-id: program-id }))
)

;; Get severity bounty amount
(define-read-only (get-severity-bounty (program-id uint) (severity uint))
  (ok (map-get? severity-bounties { program-id: program-id, severity: severity }))
)

;; Get vulnerability info
(define-read-only (get-vulnerability-info (vulnerability-id uint))
  (ok (map-get? vulnerabilities { vulnerability-id: vulnerability-id }))
)

;; Get researcher stats
(define-read-only (get-researcher-stats (researcher principal))
  (ok (map-get? researcher-stats { researcher: researcher }))
)

;; Get disclosure info
(define-read-only (get-disclosure-info (vulnerability-id uint))
  (ok (map-get? disclosure-timeline { vulnerability-id: vulnerability-id }))
)

;; Get platform stats
(define-read-only (get-platform-stats)
  (ok {
    total-programs: (- (var-get next-program-id) u1),
    total-vulnerabilities: (- (var-get next-vulnerability-id) u1),
    total-bounties-paid: (var-get total-bounties-paid),
    platform-fee: (var-get platform-fee-percentage)
  })
)

;; private functions

;; Update researcher submission count
(define-private (update-researcher-submissions (researcher principal))
  (let
    (
      (current-stats (default-to
        { total-submissions: u0, accepted-submissions: u0, total-earned: u0, reputation-score: u0 }
        (map-get? researcher-stats { researcher: researcher })
      ))
    )
    (map-set researcher-stats
      { researcher: researcher }
      (merge current-stats {
        total-submissions: (+ (get total-submissions current-stats) u1)
      })
    )
    true
  )
)

;; Update researcher earnings
(define-private (update-researcher-earnings (researcher principal) (amount uint))
  (let
    (
      (current-stats (default-to
        { total-submissions: u0, accepted-submissions: u0, total-earned: u0, reputation-score: u0 }
        (map-get? researcher-stats { researcher: researcher })
      ))
    )
    (map-set researcher-stats
      { researcher: researcher }
      (merge current-stats {
        accepted-submissions: (+ (get accepted-submissions current-stats) u1),
        total-earned: (+ (get total-earned current-stats) amount),
        reputation-score: (+ (get reputation-score current-stats) u10)
      })
    )
    true
  )
)

;; Track program submissions
(define-private (update-program-submission (program-id uint) (researcher principal))
  (let
    (
      (current (default-to
        { submission-count: u0, last-submission: u0 }
        (map-get? program-submissions { program-id: program-id, researcher: researcher })
      ))
    )
    (map-set program-submissions
      { program-id: program-id, researcher: researcher }
      {
        submission-count: (+ (get submission-count current) u1),
        last-submission: stacks-block-height
      }
    )
    true
  )
)
