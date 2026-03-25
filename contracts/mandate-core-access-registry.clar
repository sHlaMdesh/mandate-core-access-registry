;; mandate-core
;; Response code declarations for operation outcomes
(define-constant CODE_ENTITY_NOT_FOUND (err u301))
(define-constant CODE_ENTITY_DUPLICATE (err u302))
(define-constant CODE_IDENTIFIER_ERROR (err u303))
(define-constant CODE_VALUE_OUT_OF_RANGE (err u304))
(define-constant CODE_PERMISSION_DENIED (err u305))
(define-constant CODE_COORDINATE_ERROR (err u306))
(define-constant CODE_FUNCTION_DISABLED (err u307))
(define-constant CODE_ACCESS_RESTRICTED (err u308))
(define-constant CODE_TOKEN_MISMATCH (err u309))
(define-constant CODE_PRINCIPAL_INVALID (err u310))
(define-constant CODE_MARKER_DUPLICATE (err u311))
(define-constant CODE_MARKER_NOT_FOUND (err u312))

;; Contract deployer designation
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; Storage mechanism for sequential identification
(define-data-var entity-id-tracker uint u0)

;; Core entity repository structure
(define-map entity-data-repository
  { entity-id: uint }
  {
    entity-name: (string-ascii 64),
    controller: principal,
    numeric-attribute: uint,
    creation-timestamp: uint,
    coordinate-reference: (string-ascii 32),
    supplementary-info: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Personal marker collection structure
(define-map marker-collection-store
  { controller: principal, entity-id: uint }
  {
    marker-created: uint,
    marker-modified: uint
  }
)

;; Access control permission structure
(define-map access-permission-registry
  { entity-id: uint, observer-principal: principal }
  { 
    permission-granted: bool,
    granted-by-principal: principal,
    grant-timestamp: uint
  }
)

;; Entity modification operation
(define-public (modify-entity-attributes (entity-id uint) (updated-name (string-ascii 64)) (updated-numeric uint) 
                                         (updated-coordinate (string-ascii 32)) (updated-supplementary (string-ascii 128)) 
                                         (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) CODE_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-present? entity-id) CODE_ENTITY_NOT_FOUND)
    (asserts! (is-eq (get controller entity-record) tx-sender) CODE_PERMISSION_DENIED)
    (asserts! (> (len updated-name) u0) CODE_IDENTIFIER_ERROR)
    (asserts! (< (len updated-name) u65) CODE_IDENTIFIER_ERROR)
    (asserts! (numeric-within-bounds? updated-numeric) CODE_VALUE_OUT_OF_RANGE)
    (asserts! (> (len updated-coordinate) u0) CODE_COORDINATE_ERROR)
    (asserts! (< (len updated-coordinate) u33) CODE_COORDINATE_ERROR)
    (asserts! (> (len updated-supplementary) u0) CODE_IDENTIFIER_ERROR)
    (asserts! (< (len updated-supplementary) u129) CODE_IDENTIFIER_ERROR)
    (asserts! (tag-collection-valid? updated-tags) CODE_IDENTIFIER_ERROR)

    (map-set entity-data-repository
      { entity-id: entity-id }
      (merge entity-record { 
        entity-name: updated-name, 
        numeric-attribute: updated-numeric, 
        coordinate-reference: updated-coordinate, 
        supplementary-info: updated-supplementary, 
        classification-tags: updated-tags 
      })
    )
    (ok true)
  )
)

;; Permission assignment operation
(define-public (assign-observer-permission (entity-id uint) (observer principal))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) CODE_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-present? entity-id) CODE_ENTITY_NOT_FOUND)
    (asserts! (is-entity-controller? entity-id tx-sender) CODE_PERMISSION_DENIED)
    (asserts! (not (is-eq observer tx-sender)) CODE_TOKEN_MISMATCH)

    (map-set access-permission-registry
      { entity-id: entity-id, observer-principal: observer }
      { 
        permission-granted: true,
        granted-by-principal: tx-sender,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Permission revocation operation
(define-public (revoke-observer-permission (entity-id uint) (observer principal))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) CODE_ENTITY_NOT_FOUND))
      (permission-record (unwrap! (map-get? access-permission-registry { entity-id: entity-id, observer-principal: observer }) CODE_PERMISSION_DENIED))
    )
    (asserts! (entity-present? entity-id) CODE_ENTITY_NOT_FOUND)
    (asserts! (is-entity-controller? entity-id tx-sender) CODE_PERMISSION_DENIED)
    (asserts! (not (is-eq observer tx-sender)) CODE_TOKEN_MISMATCH)

    (map-delete access-permission-registry { entity-id: entity-id, observer-principal: observer })

    (if (marker-present? entity-id observer)
      (map-delete marker-collection-store { controller: observer, entity-id: entity-id })
      true
    )
    (ok true)
  )
)

;; Marker addition operation
(define-public (insert-personal-marker (entity-id uint))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) CODE_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-present? entity-id) CODE_ENTITY_NOT_FOUND)
    (asserts! (observer-has-permission? entity-id tx-sender) CODE_ACCESS_RESTRICTED)
    (asserts! (not (marker-present? entity-id tx-sender)) CODE_MARKER_DUPLICATE)

    (map-insert marker-collection-store
      { controller: tx-sender, entity-id: entity-id }
      {
        marker-created: block-height,
        marker-modified: block-height
      }
    )
    (ok true)
  )
)


;; Validation check for principal legitimacy
(define-private (legitimate-principal? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Tag format validation function
(define-private (tag-format-valid? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Tag collection validation function
(define-private (tag-collection-valid? (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter tag-format-valid? tags)) (len tags))
  )
)

;; Numeric boundary validation function
(define-private (numeric-within-bounds? (val uint))
  (and (> val u0) (< val u1000000000))
)

;; Entity existence verification function
(define-private (entity-present? (entity-id uint))
  (is-some (map-get? entity-data-repository { entity-id: entity-id }))
)

;; Controller authorization verification function
(define-private (is-entity-controller? (entity-id uint) (controller principal))
  (match (map-get? entity-data-repository { entity-id: entity-id })
    entity-record (is-eq (get controller entity-record) controller)
    false
  )
)

;; Observer permission verification function
(define-private (observer-has-permission? (entity-id uint) (observer principal))
  (match (map-get? access-permission-registry { entity-id: entity-id, observer-principal: observer })
    permission-record (get permission-granted permission-record)
    false
  )
)

;; Marker existence verification function
(define-private (marker-present? (entity-id uint) (controller principal))
  (is-some (map-get? marker-collection-store { controller: controller, entity-id: entity-id }))
)

;; Numeric attribute retrieval function
(define-private (retrieve-numeric-attribute (entity-id uint))
  (default-to u0 
    (get numeric-attribute 
      (map-get? entity-data-repository { entity-id: entity-id })
    )
  )
)

;; Entity creation operation
(define-public (register-new-entity (name (string-ascii 64)) (numeric-val uint) (coordinate (string-ascii 32)) 
                                    (supplementary (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-entity-id (+ (var-get entity-id-tracker) u1))
    )
    (asserts! (> (len name) u0) CODE_IDENTIFIER_ERROR)
    (asserts! (< (len name) u65) CODE_IDENTIFIER_ERROR)
    (asserts! (numeric-within-bounds? numeric-val) CODE_VALUE_OUT_OF_RANGE)
    (asserts! (> (len coordinate) u0) CODE_COORDINATE_ERROR)
    (asserts! (< (len coordinate) u33) CODE_COORDINATE_ERROR)
    (asserts! (> (len supplementary) u0) CODE_IDENTIFIER_ERROR)
    (asserts! (< (len supplementary) u129) CODE_IDENTIFIER_ERROR)
    (asserts! (tag-collection-valid? tags) CODE_IDENTIFIER_ERROR)

    (map-insert entity-data-repository
      { entity-id: next-entity-id }
      {
        entity-name: name,
        controller: tx-sender,
        numeric-attribute: numeric-val,
        creation-timestamp: block-height,
        coordinate-reference: coordinate,
        supplementary-info: supplementary,
        classification-tags: tags
      }
    )

    (map-insert access-permission-registry
      { entity-id: next-entity-id, observer-principal: tx-sender }
      { 
        permission-granted: true,
        granted-by-principal: tx-sender,
        grant-timestamp: block-height
      }
    )

    (var-set entity-id-tracker next-entity-id)
    (ok next-entity-id)
  )
)

;; Controller reassignment operation
(define-public (reassign-entity-controller (entity-id uint) (replacement-controller principal))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) CODE_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-present? entity-id) CODE_ENTITY_NOT_FOUND)
    (asserts! (is-entity-controller? entity-id tx-sender) CODE_PERMISSION_DENIED)
    (asserts! (not (is-eq replacement-controller tx-sender)) CODE_TOKEN_MISMATCH)
    (asserts! (legitimate-principal? replacement-controller) CODE_PRINCIPAL_INVALID)

    (map-set entity-data-repository
      { entity-id: entity-id }
      (merge entity-record { controller: replacement-controller })
    )

    (map-set access-permission-registry
      { entity-id: entity-id, observer-principal: replacement-controller }
      {
        permission-granted: true,
        granted-by-principal: tx-sender,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Administrative override operation
(define-public (administrative-controller-override (entity-id uint) (replacement-controller principal) (rationale-text (string-ascii 64)))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) CODE_ENTITY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_ADMINISTRATOR) CODE_PERMISSION_DENIED)
    (asserts! (entity-present? entity-id) CODE_ENTITY_NOT_FOUND)
    (asserts! (legitimate-principal? replacement-controller) CODE_PRINCIPAL_INVALID)
    (asserts! (> (len rationale-text) u0) CODE_IDENTIFIER_ERROR)
    (asserts! (< (len rationale-text) u65) CODE_IDENTIFIER_ERROR)
    (asserts! (not (is-eq replacement-controller (get controller entity-record))) CODE_TOKEN_MISMATCH)

    (map-set entity-data-repository
      { entity-id: entity-id }
      (merge entity-record { controller: replacement-controller })
    )

    (map-set access-permission-registry
      { entity-id: entity-id, observer-principal: replacement-controller }
      {
        permission-granted: true,
        granted-by-principal: SYSTEM_ADMINISTRATOR,
        grant-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Comprehensive validation operation
(define-public (execute-comprehensive-validation (entity-id uint))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) CODE_ENTITY_NOT_FOUND))
      (controller-permission-record (map-get? access-permission-registry { entity-id: entity-id, observer-principal: (get controller entity-record) }))
    )
    (asserts! (entity-present? entity-id) CODE_ENTITY_NOT_FOUND)
    (asserts! (is-entity-controller? entity-id tx-sender) CODE_PERMISSION_DENIED)

    (asserts! (is-some controller-permission-record) CODE_ACCESS_RESTRICTED)
    (asserts! (and (> (len (get entity-name entity-record)) u0) (< (len (get entity-name entity-record)) u65)) CODE_IDENTIFIER_ERROR)
    (asserts! (numeric-within-bounds? (get numeric-attribute entity-record)) CODE_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get coordinate-reference entity-record)) u0) (< (len (get coordinate-reference entity-record)) u33)) CODE_COORDINATE_ERROR)
    (asserts! (and (> (len (get supplementary-info entity-record)) u0) (< (len (get supplementary-info entity-record)) u129)) CODE_IDENTIFIER_ERROR)
    (asserts! (tag-collection-valid? (get classification-tags entity-record)) CODE_IDENTIFIER_ERROR)

    (ok true)
  )
)

;; Activity logging operation
(define-public (log-entity-activity (entity-id uint) (activity-category (string-ascii 32)) (activity-details (string-ascii 96)))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) CODE_ENTITY_NOT_FOUND))
    )
    (asserts! (entity-present? entity-id) CODE_ENTITY_NOT_FOUND)
    (asserts! (observer-has-permission? entity-id tx-sender) CODE_ACCESS_RESTRICTED)
    (asserts! (> (len activity-category) u0) CODE_IDENTIFIER_ERROR)
    (asserts! (< (len activity-category) u33) CODE_IDENTIFIER_ERROR)
    (asserts! (> (len activity-details) u0) CODE_IDENTIFIER_ERROR)
    (asserts! (< (len activity-details) u97) CODE_IDENTIFIER_ERROR)

    (map-set access-permission-registry
      { entity-id: entity-id, observer-principal: tx-sender }
      { 
        permission-granted: true,
        granted-by-principal: tx-sender,
        grant-timestamp: block-height
      }
    )

    (ok block-height)
  )
)

;; Advanced verification operation
(define-public (execute-advanced-verification (entity-id uint) (verification-token uint) (verification-category (string-ascii 32)))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) CODE_ENTITY_NOT_FOUND))
      (permission-record (unwrap! (map-get? access-permission-registry { entity-id: entity-id, observer-principal: tx-sender }) CODE_ACCESS_RESTRICTED))
      (computed-hash (+ entity-id block-height (get numeric-attribute entity-record)))
    )
    (asserts! (entity-present? entity-id) CODE_ENTITY_NOT_FOUND)
    (asserts! (observer-has-permission? entity-id tx-sender) CODE_ACCESS_RESTRICTED)
    (asserts! (> (len verification-category) u0) CODE_IDENTIFIER_ERROR)
    (asserts! (< (len verification-category) u33) CODE_IDENTIFIER_ERROR)
    (asserts! (> verification-token u0) CODE_TOKEN_MISMATCH)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-token u1000)) CODE_TOKEN_MISMATCH)

    (map-set access-permission-registry
      { entity-id: entity-id, observer-principal: tx-sender }
      (merge permission-record { grant-timestamp: block-height })
    )

    (ok computed-hash)
  )
)

