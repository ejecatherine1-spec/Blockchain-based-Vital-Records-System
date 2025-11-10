(define-constant ERR-UNAUTHORIZED u401)
(define-constant ERR-INVALID-HASH u400)
(define-constant ERR-INVALID-USER-ID u402)
(define-constant ERR-INVALID-PARENT-ID u403)
(define-constant ERR-CERTIFICATE-EXISTS u415)
(define-constant ERR-VERIFICATION-FAILED u420)
(define-constant ERR-INVALID-BIRTH-DATE u421)
(define-constant ERR-INVALID-PLACE u422)
(define-constant ERR-ISSUER-NOT-REGISTERED u423)

(define-constant BIRTH-TYPE u1)

(define-data-var next-birth-id uint u0)

(define-map birth-records
  uint
  {
    cert-hash: (buff 32),
    user-id: uint,
    birth-date: uint,
    birth-place: (string-utf8 100),
    parent1-id: uint,
    parent2-id: (optional uint),
    issued-at: uint,
    issuer: principal,
    metadata-hash: (buff 32)
  }
)

(define-map birth-hash-index
  (buff 32)
  uint
)

(define-map issuer-registry
  principal
  bool
)

(define-data-var admin principal tx-sender)

(define-read-only (get-birth (id uint))
  (map-get? birth-records id)
)

(define-read-only (get-birth-by-hash (cert-hash (buff 32)))
  (match (map-get? birth-hash-index cert-hash)
    id (map-get? birth-records id)
    none
  )
)

(define-read-only (is-registered-issuer (issuer principal))
  (default-to false (map-get? issuer-registry issuer))
)

(define-private (validate-hash (hash (buff 32)))
  (if (is-eq (len hash) u32)
      (ok true)
      (err ERR-INVALID-HASH))
)

(define-private (validate-user-id (user-id uint))
  (if (> user-id u0)
      (ok true)
      (err ERR-INVALID-USER-ID))
)

(define-private (validate-parent-id (parent-id uint))
  (if (> parent-id u0)
      (ok true)
      (err ERR-INVALID-PARENT-ID))
)

(define-private (validate-birth-date (date uint))
  (if (and (>= date u0) (<= date block-height))
      (ok true)
      (err ERR-INVALID-BIRTH-DATE))
)

(define-private (validate-place (place (string-utf8 100)))
  (if (and (> (len place) u0) (<= (len place) u100))
      (ok true)
      (err ERR-INVALID-PLACE))
)

(define-private (is-admin)
  (is-eq tx-sender (var-get admin))
)

(define-public (register-issuer (issuer principal))
  (begin
    (asserts! (is-admin) (err ERR-UNAUTHORIZED))
    (map-set issuer-registry issuer true)
    (ok true)
  )
)

(define-public (remove-issuer (issuer principal))
  (begin
    (asserts! (is-admin) (err ERR-UNAUTHORIZED))
    (map-delete issuer-registry issuer)
    (ok true)
  )
)

(define-public (issue-birth
  (cert-hash (buff 32))
  (user-id uint)
  (birth-date uint)
  (birth-place (string-utf8 100))
  (parent1-id uint)
  (parent2-id (optional uint))
  (metadata-hash (buff 32))
)
  (let (
    (birth-id (var-get next-birth-id))
    (existing-id (map-get? birth-hash-index cert-hash))
  )
    (asserts! (is-registered-issuer tx-sender) (err ERR-ISSUER-NOT-REGISTERED))
    (try! (validate-hash cert-hash))
    (try! (validate-user-id user-id))
    (try! (validate-birth-date birth-date))
    (try! (validate-place birth-place))
    (try! (validate-parent-id parent1-id))
    (try! (validate-hash metadata-hash))
    (asserts! (is-none existing-id) (err ERR-CERTIFICATE-EXISTS))
    (match parent2-id
      p2 (try! (validate-parent-id p2))
      (ok true)
    )
    (let ((verification-result (contract-call? .Verification register-certificate
          cert-hash user-id BIRTH-TYPE none metadata-hash)))
      (asserts! (is-ok verification-result) (err ERR-VERIFICATION-FAILED))
    )
    (map-set birth-records birth-id
      {
        cert-hash: cert-hash,
        user-id: user-id,
        birth-date: birth-date,
        birth-place: birth-place,
        parent1-id: parent1-id,
        parent2-id: parent2-id,
        issued-at: block-height,
        issuer: tx-sender,
        metadata-hash: metadata-hash
      }
    )
    (map-set birth-hash-index cert-hash birth-id)
    (var-set next-birth-id (+ birth-id u1))
    (ok birth-id)
  )
)

(define-public (get-birth-count)
  (ok (var-get next-birth-id))
)