;; verification.clar
(define-constant ERR-NOT-FOUND u404)
(define-constant ERR-UNAUTHORIZED u401)
(define-constant ERR-INVALID-HASH u400)
(define-constant ERR-INVALID-USER-ID u402)
(define-constant ERR-INVALID-ISSUER u403)
(define-constant ERR-CERTIFICATE-REVOKED u410)
(define-constant ERR-LINKAGE-FAILURE u411)
(define-constant ERR-INVALID-TIMESTAMP u412)
(define-constant ERR-ACCESS-DENIED u413)
(define-constant ERR-INVALID-CERT-TYPE u414)
(define-constant ERR-DUPLICATE-ENTRY u415)

(define-constant CERT-TYPE-BIRTH u1)
(define-constant CERT-TYPE-DEATH u2)

(define-data-var next-certificate-id uint u0)

(define-map certificates
  uint
  {
    cert-hash: (buff 32),
    user-id: uint,
    cert-type: uint,
    issued-at: uint,
    issuer: principal,
    linked-id: (optional uint),
    revoked: bool,
    metadata-hash: (buff 32)
  }
)

(define-map cert-hash-index
  (buff 32)
  uint
)

(define-map user-certificates
  { user-id: uint, cert-type: uint }
  (list 100 uint)
)

(define-map authorized-verifiers
  principal
  bool
)

(define-data-var admin principal tx-sender)

(define-read-only (get-certificate (id uint))
  (map-get? certificates id)
)

(define-read-only (get-certificate-by-hash (cert-hash (buff 32)))
  (match (map-get? cert-hash-index cert-hash)
    id (map-get? certificates id)
    none
  )
)

(define-read-only (get-user-certificates (user-id uint) (cert-type uint))
  (default-to (list) (map-get? user-certificates { user-id: user-id, cert-type: cert-type }))
)

(define-read-only (is-authorized-verifier (verifier principal))
  (default-to false (map-get? authorized-verifiers verifier))
)

(define-private (validate-hash (hash (buff 32)))
  (if (and (> (len hash) u0) (is-eq (len hash) u32))
      (ok true)
      (err ERR-INVALID-HASH))
)

(define-private (validate-user-id (user-id uint))
  (if (> user-id u0)
      (ok true)
      (err ERR-INVALID-USER-ID))
)

(define-private (validate-cert-type (cert-type uint))
  (if (or (is-eq cert-type CERT-TYPE-BIRTH) (is-eq cert-type CERT-TYPE-DEATH))
      (ok true)
      (err ERR-INVALID-CERT-TYPE))
)

(define-private (is-admin)
  (is-eq tx-sender (var-get admin))
)

(define-public (register-certificate
  (cert-hash (buff 32))
  (user-id uint)
  (cert-type uint)
  (linked-id (optional uint))
  (metadata-hash (buff 32))
)
  (let (
    (cert-id (var-get next-certificate-id))
    (existing-id (map-get? cert-hash-index cert-hash))
  )
    (asserts! (is-admin) (err ERR-UNAUTHORIZED))
    (try! (validate-hash cert-hash))
    (try! (validate-user-id user-id))
    (try! (validate-cert-type cert-type))
    (try! (validate-hash metadata-hash))
    (asserts! (is-none existing-id) (err ERR-DUPLICATE-ENTRY))
    (map-set certificates cert-id
      {
        cert-hash: cert-hash,
        user-id: user-id,
        cert-type: cert-type,
        issued-at: block-height,
        issuer: tx-sender,
        linked-id: linked-id,
        revoked: false,
        metadata-hash: metadata-hash
      }
    )
    (map-set cert-hash-index cert-hash cert-id)
    (map-set user-certificates
      { user-id: user-id, cert-type: cert-type }
      (unwrap! (as-max-len? (append (get-user-certificates user-id cert-type) cert-id) u100) (err ERR-ACCESS-DENIED))
    )
    (var-set next-certificate-id (+ cert-id u1))
    (ok cert-id)
  )
)

(define-public (revoke-certificate (cert-id uint))
  (let ((cert (unwrap! (map-get? certificates cert-id) (err ERR-NOT-FOUND))))
    (asserts! (is-admin) (err ERR-UNAUTHORIZED))
    (asserts! (not (get revoked cert)) (err ERR-CERTIFICATE-REVOKED))
    (map-set certificates cert-id
      (merge cert { revoked: true })
    )
    (ok true)
  )
)

(define-public (add-verifier (verifier principal))
  (begin
    (asserts! (is-admin) (err ERR-UNAUTHORIZED))
    (map-set authorized-verifiers verifier true)
    (ok true)
  )
)

(define-public (remove-verifier (verifier principal))
  (begin
    (asserts! (is-admin) (err ERR-UNAUTHORIZED))
    (map-delete authorized-verifiers verifier)
    (ok true)
  )
)

(define-read-only (verify-birth (cert-hash (buff 32)) (user-id uint))
  (match (get-certificate-by-hash cert-hash)
    cert
      (if (and
            (is-eq (get user-id cert) user-id)
            (is-eq (get cert-type cert) CERT-TYPE-BIRTH)
            (not (get revoked cert))
          )
          (ok {
            exists: true,
            cert-id: (map-get? cert-hash-index cert-hash),
            user-id: (get user-id cert),
            issued-at: (get issued-at cert),
            issuer: (get issuer cert),
            metadata-hash: (get metadata-hash cert),
            verified: true
          })
          (err ERR-ACCESS-DENIED))
    (err ERR-NOT-FOUND))
)

(define-read-only (verify-death (cert-hash (buff 32)) (linked-birth-id uint))
  (match (get-certificate-by-hash cert-hash)
    death-cert
      (if (and
            (is-eq (get cert-type death-cert) CERT-TYPE-DEATH)
            (not (get revoked death-cert))
            (match (get linked-id death-cert)
              linked-id (is-eq linked-id (some linked-birth-id))
              false
            )
          )
          (let ((birth-cert (unwrap! (map-get? certificates linked-birth-id) (err ERR-LINKAGE-FAILURE))))
            (if (and
                  (is-eq (get cert-type birth-cert) CERT-TYPE-BIRTH)
                  (not (get revoked birth-cert))
                )
                (ok {
                  exists: true,
                  death-id: (map-get? cert-hash-index cert-hash),
                  birth-id: linked-birth-id,
                  issued-at: (get issued-at death-cert),
                  verified: true
                })
                (err ERR-LINKAGE-FAILURE)
            )
          )
          (err ERR-ACCESS-DENIED))
    (err ERR-NOT-FOUND))
)

(define-read-only (get-certificate-count)
  (ok (var-get next-certificate-id))
)