;; IoTChain Device Registry Contract
;; This contract handles device registration, ownership management, and manufacturer certification

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-device-not-found (err u102))
(define-constant err-device-exists (err u103))
(define-constant err-manufacturer-not-found (err u104))
(define-constant err-manufacturer-exists (err u105))
(define-constant err-invalid-device-type (err u106))
(define-constant err-transfer-to-self (err u107))
(define-constant err-insufficient-payment (err u108))
(define-constant err-device-inactive (err u109))
(define-constant err-invalid-manufacturer (err u110))

;; Device type constants
(define-constant device-type-sensor "sensor")
(define-constant device-type-controller "controller")
(define-constant device-type-gateway "gateway")
(define-constant device-type-actuator "actuator")
(define-constant device-type-camera "camera")
(define-constant device-type-speaker "speaker")
(define-constant device-type-display "display")
(define-constant device-type-wearable "wearable")

;; Device status constants
(define-constant status-active "active")
(define-constant status-inactive "inactive")
(define-constant status-maintenance "maintenance")
(define-constant status-decommissioned "decommissioned")

;; Registration fee constants (in microSTX)
(define-constant basic-registration-fee u1000000) ;; 1 STX
(define-constant premium-registration-fee u5000000) ;; 5 STX
(define-constant manufacturer-certification-fee u10000000) ;; 10 STX

;; Data Variables
(define-data-var next-device-id uint u1)
(define-data-var next-manufacturer-id uint u1)
(define-data-var total-devices uint u0)
(define-data-var total-manufacturers uint u0)
(define-data-var registry-revenue uint u0)

;; Device Data Structure
(define-map devices
  { device-id: uint }
  {
    device-hash: (buff 32),
    owner: principal,
    manufacturer-id: uint,
    device-name: (string-ascii 100),
    device-type: (string-ascii 20),
    model: (string-ascii 50),
    serial-number: (string-ascii 100),
    mac-address: (string-ascii 17),
    firmware-version: (string-ascii 20),
    hardware-version: (string-ascii 20),
    manufacturing-date: uint,
    registration-date: uint,
    last-updated: uint,
    status: (string-ascii 20),
    location: (string-ascii 100),
    is-certified: bool,
    warranty-expiry: uint,
    registration-fee-paid: uint
  }
)

;; Device hash to ID mapping for quick lookup
(define-map device-hash-to-id
  { device-hash: (buff 32) }
  { device-id: uint }
)

;; Owner device tracking
(define-map owner-devices
  { owner: principal, device-index: uint }
  { device-id: uint }
)

(define-map owner-device-count
  { owner: principal }
  { count: uint }
)

;; Manufacturer Data Structure
(define-map manufacturers
  { manufacturer-id: uint }
  {
    company-name: (string-ascii 100),
    contact-address: principal,
    certification-authority: (string-ascii 100),
    certification-date: uint,
    is-verified: bool,
    total-devices-registered: uint,
    reputation-score: uint,
    country: (string-ascii 50),
    website: (string-ascii 200),
    contact-email: (string-ascii 100),
    registration-date: uint,
    certification-fee-paid: uint
  }
)

;; Manufacturer name to ID mapping
(define-map manufacturer-name-to-id
  { company-name: (string-ascii 100) }
  { manufacturer-id: uint }
)

;; Device transfer history
(define-map device-transfers
  { transfer-id: uint }
  {
    device-id: uint,
    from-owner: principal,
    to-owner: principal,
    transfer-date: uint,
    transfer-price: uint,
    transfer-reason: (string-ascii 100)
  }
)

(define-data-var next-transfer-id uint u1)

;; Device categories for advanced filtering
(define-map device-categories
  { category-name: (string-ascii 30) }
  {
    description: (string-ascii 200),
    device-count: uint,
    is-active: bool
  }
)

;; Read-only functions

;; Get device information by device ID
(define-read-only (get-device (device-id uint))
  (map-get? devices { device-id: device-id })
)

;; Get device information by device hash
(define-read-only (get-device-by-hash (device-hash (buff 32)))
  (match (map-get? device-hash-to-id { device-hash: device-hash })
    device-data (get-device (get device-id device-data))
    none
  )
)

;; Get manufacturer information
(define-read-only (get-manufacturer (manufacturer-id uint))
  (map-get? manufacturers { manufacturer-id: manufacturer-id })
)

;; Get manufacturer by company name
(define-read-only (get-manufacturer-by-name (company-name (string-ascii 100)))
  (match (map-get? manufacturer-name-to-id { company-name: company-name })
    manufacturer-data (get-manufacturer (get manufacturer-id manufacturer-data))
    none
  )
)

;; Check if device exists
(define-read-only (device-exists (device-hash (buff 32)))
  (is-some (get-device-by-hash device-hash))
)

;; Check if device is owned by a principal
(define-read-only (is-device-owner (device-id uint) (owner principal))
  (match (get-device device-id)
    device
    (is-eq (get owner device) owner)
    false
  )
)

;; Get devices owned by a principal
(define-read-only (get-owner-device-count (owner principal))
  (default-to { count: u0 } (map-get? owner-device-count { owner: owner }))
)

;; Get contract statistics
(define-read-only (get-registry-stats)
  {
    total-devices: (var-get total-devices),
    total-manufacturers: (var-get total-manufacturers),
    registry-revenue: (var-get registry-revenue),
    next-device-id: (var-get next-device-id),
    next-manufacturer-id: (var-get next-manufacturer-id)
  }
)

;; Validate device type
(define-read-only (is-valid-device-type (device-type (string-ascii 20)))
  (or
    (is-eq device-type device-type-sensor)
    (or
      (is-eq device-type device-type-controller)
      (or
        (is-eq device-type device-type-gateway)
        (or
          (is-eq device-type device-type-actuator)
          (or
            (is-eq device-type device-type-camera)
            (or
              (is-eq device-type device-type-speaker)
              (or
                (is-eq device-type device-type-display)
                (is-eq device-type device-type-wearable)
              )
            )
          )
        )
      )
    )
  )
)

;; Calculate registration fee based on device type
(define-read-only (calculate-registration-fee (device-type (string-ascii 20)) (is-premium bool))
  (if is-premium
    premium-registration-fee
    basic-registration-fee
  )
)

;; Get device transfer history
(define-read-only (get-transfer-history (device-id uint))
  ;; In a full implementation, this would return an array of transfers
  ;; For now, we'll return the count of transfers
  (let (
    (transfer-count u0) ;; Simplified for this implementation
  )
    {
      device-id: device-id,
      total-transfers: transfer-count
    }
  )
)

;; Public functions

;; Register a new manufacturer
(define-public (register-manufacturer 
  (company-name (string-ascii 100))
  (certification-authority (string-ascii 100))
  (country (string-ascii 50))
  (website (string-ascii 200))
  (contact-email (string-ascii 100))
)
  (let (
    (manufacturer-id (var-get next-manufacturer-id))
  )
    ;; Check if manufacturer already exists
    (asserts! (is-none (get-manufacturer-by-name company-name)) err-manufacturer-exists)
    
    ;; Process certification fee
    (try! (stx-transfer? manufacturer-certification-fee tx-sender contract-owner))
    
    ;; Create manufacturer record
    (map-set manufacturers
      { manufacturer-id: manufacturer-id }
      {
        company-name: company-name,
        contact-address: tx-sender,
        certification-authority: certification-authority,
        certification-date: stacks-block-height,
        is-verified: false, ;; Requires manual verification
        total-devices-registered: u0,
        reputation-score: u100, ;; Starting score
        country: country,
        website: website,
        contact-email: contact-email,
        registration-date: stacks-block-height,
        certification-fee-paid: manufacturer-certification-fee
      }
    )
    
    ;; Map company name to manufacturer ID
    (map-set manufacturer-name-to-id
      { company-name: company-name }
      { manufacturer-id: manufacturer-id }
    )
    
    ;; Update counters
    (var-set next-manufacturer-id (+ manufacturer-id u1))
    (var-set total-manufacturers (+ (var-get total-manufacturers) u1))
    (var-set registry-revenue (+ (var-get registry-revenue) manufacturer-certification-fee))
    
    (ok manufacturer-id)
  )
)

;; Register a new IoT device
(define-public (register-device
  (device-hash (buff 32))
  (manufacturer-id uint)
  (device-name (string-ascii 100))
  (device-type (string-ascii 20))
  (model (string-ascii 50))
  (serial-number (string-ascii 100))
  (mac-address (string-ascii 17))
  (firmware-version (string-ascii 20))
  (hardware-version (string-ascii 20))
  (manufacturing-date uint)
  (location (string-ascii 100))
  (warranty-expiry uint)
  (is-premium bool)
)
  (let (
    (device-id (var-get next-device-id))
    (registration-fee (calculate-registration-fee device-type is-premium))
  )
    ;; Validate inputs
    (asserts! (not (device-exists device-hash)) err-device-exists)
    (asserts! (is-valid-device-type device-type) err-invalid-device-type)
    (asserts! (is-some (get-manufacturer manufacturer-id)) err-manufacturer-not-found)
    
    ;; Process registration fee
    (try! (stx-transfer? registration-fee tx-sender contract-owner))
    
    ;; Create device record
    (map-set devices
      { device-id: device-id }
      {
        device-hash: device-hash,
        owner: tx-sender,
        manufacturer-id: manufacturer-id,
        device-name: device-name,
        device-type: device-type,
        model: model,
        serial-number: serial-number,
        mac-address: mac-address,
        firmware-version: firmware-version,
        hardware-version: hardware-version,
        manufacturing-date: manufacturing-date,
        registration-date: stacks-block-height,
        last-updated: stacks-block-height,
        status: status-active,
        location: location,
        is-certified: is-premium,
        warranty-expiry: warranty-expiry,
        registration-fee-paid: registration-fee
      }
    )
    
    ;; Map device hash to device ID
    (map-set device-hash-to-id
      { device-hash: device-hash }
      { device-id: device-id }
    )
    
    ;; Update owner device tracking
    (let (
      (current-count (get count (get-owner-device-count tx-sender)))
      (new-count (+ current-count u1))
    )
      (map-set owner-device-count
        { owner: tx-sender }
        { count: new-count }
      )
      
      (map-set owner-devices
        { owner: tx-sender, device-index: new-count }
        { device-id: device-id }
      )
    )
    
    ;; Update manufacturer device count
    (match (get-manufacturer manufacturer-id)
      manufacturer
      (map-set manufacturers
        { manufacturer-id: manufacturer-id }
        (merge manufacturer {
          total-devices-registered: (+ (get total-devices-registered manufacturer) u1)
        })
      )
      false
    )
    
    ;; Update global counters
    (var-set next-device-id (+ device-id u1))
    (var-set total-devices (+ (var-get total-devices) u1))
    (var-set registry-revenue (+ (var-get registry-revenue) registration-fee))
    
    (ok device-id)
  )
)

;; Transfer device ownership
(define-public (transfer-device-ownership (device-id uint) (new-owner principal) (transfer-price uint) (reason (string-ascii 100)))
  (let (
    (transfer-id (var-get next-transfer-id))
  )
    (match (get-device device-id)
      device
      (let (
        (current-owner (get owner device))
      )
        ;; Validate transfer
        (asserts! (is-eq tx-sender current-owner) err-not-authorized)
        (asserts! (not (is-eq current-owner new-owner)) err-transfer-to-self)
        (asserts! (is-eq (get status device) status-active) err-device-inactive)
        
        ;; Update device ownership
        (map-set devices
          { device-id: device-id }
          (merge device {
            owner: new-owner,
            last-updated: stacks-block-height
          })
        )
        
        ;; Record transfer history
        (map-set device-transfers
          { transfer-id: transfer-id }
          {
            device-id: device-id,
            from-owner: current-owner,
            to-owner: new-owner,
            transfer-date: stacks-block-height,
            transfer-price: transfer-price,
            transfer-reason: reason
          }
        )
        
        ;; Update owner device counts
        (let (
          (old-owner-count (get count (get-owner-device-count current-owner)))
          (new-owner-count (get count (get-owner-device-count new-owner)))
        )
          (map-set owner-device-count
            { owner: current-owner }
            { count: (if (> old-owner-count u0) (- old-owner-count u1) u0) }
          )
          
          (map-set owner-device-count
            { owner: new-owner }
            { count: (+ new-owner-count u1) }
          )
          
          ;; Add to new owner's device list
          (map-set owner-devices
            { owner: new-owner, device-index: (+ new-owner-count u1) }
            { device-id: device-id }
          )
        )
        
        ;; Update counters
        (var-set next-transfer-id (+ transfer-id u1))
        
        (ok true)
      )
      err-device-not-found
    )
  )
)

;; Update device information (owner only)
(define-public (update-device-info 
  (device-id uint)
  (firmware-version (string-ascii 20))
  (location (string-ascii 100))
  (status (string-ascii 20))
)
  (match (get-device device-id)
    device
    (begin
      ;; Check authorization
      (asserts! (is-device-owner device-id tx-sender) err-not-authorized)
      
      ;; Update device information
      (map-set devices
        { device-id: device-id }
        (merge device {
          firmware-version: firmware-version,
          location: location,
          status: status,
          last-updated: stacks-block-height
        })
      )
      
      (ok true)
    )
    err-device-not-found
  )
)

;; Verify manufacturer (admin only)
(define-public (verify-manufacturer (manufacturer-id uint) (is-verified bool))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (match (get-manufacturer manufacturer-id)
      manufacturer
      (begin
        (map-set manufacturers
          { manufacturer-id: manufacturer-id }
          (merge manufacturer {
            is-verified: is-verified,
            certification-date: stacks-block-height
          })
        )
        
        (ok true)
      )
      err-manufacturer-not-found
    )
  )
)

;; Deactivate device (owner or admin)
(define-public (deactivate-device (device-id uint))
  (match (get-device device-id)
    device
    (begin
      ;; Check authorization (owner or contract admin)
      (asserts! (or (is-device-owner device-id tx-sender) (is-eq tx-sender contract-owner)) err-not-authorized)
      
      ;; Update device status
      (map-set devices
        { device-id: device-id }
        (merge device {
          status: status-decommissioned,
          last-updated: stacks-block-height
        })
      )
      
      (ok true)
    )
    err-device-not-found
  )
)

;; Emergency pause function (admin only)
(define-public (emergency-pause)
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    ;; In a real implementation, this would set a pause flag
    (ok true)
  )
)

;; title: device-registry
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

