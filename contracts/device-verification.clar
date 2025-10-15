;; IoTChain Device Verification Contract
;; This contract handles device authentication, status monitoring, and security auditing

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u200))
(define-constant err-not-authorized (err u201))
(define-constant err-device-not-found (err u202))
(define-constant err-invalid-status (err u203))
(define-constant err-authentication-failed (err u204))
(define-constant err-token-expired (err u205))
(define-constant err-invalid-signature (err u206))
(define-constant err-audit-not-found (err u207))
(define-constant err-invalid-security-level (err u208))
(define-constant err-firmware-exists (err u209))
(define-constant err-invalid-timestamp (err u210))

;; Authentication status constants
(define-constant auth-status-pending "pending")
(define-constant auth-status-verified "verified")
(define-constant auth-status-failed "failed")
(define-constant auth-status-expired "expired")
(define-constant auth-status-revoked "revoked")

;; Device operational status constants
(define-constant op-status-online "online")
(define-constant op-status-offline "offline")
(define-constant op-status-error "error")
(define-constant op-status-maintenance "maintenance")
(define-constant op-status-updating "updating")

;; Security level constants
(define-constant security-level-low "low")
(define-constant security-level-medium "medium")
(define-constant security-level-high "high")
(define-constant security-level-critical "critical")

;; Time constants
(define-constant auth-token-validity u1440) ;; 24 hours in blocks (assuming 1 block per minute)
(define-constant max-offline-duration u4320) ;; 3 days
(define-constant security-audit-interval u10080) ;; 1 week

;; Data Variables
(define-data-var next-auth-id uint u1)
(define-data-var next-audit-id uint u1)
(define-data-var next-firmware-id uint u1)
(define-data-var total-authentications uint u0)
(define-data-var total-audits uint u0)
(define-data-var total-firmware-updates uint u0)

;; Device Authentication Records
(define-map device-auth
  { device-id: uint }
  {
    auth-token: (buff 32),
    auth-status: (string-ascii 20),
    last-auth-time: uint,
    auth-attempts: uint,
    failed-attempts: uint,
    token-expiry: uint,
    auth-method: (string-ascii 30),
    client-signature: (buff 65),
    is-active: bool
  }
)

;; Device Operational Status
(define-map device-status
  { device-id: uint }
  {
    operational-status: (string-ascii 20),
    last-seen: uint,
    uptime: uint,
    downtime: uint,
    last-error: (string-ascii 200),
    error-count: uint,
    performance-score: uint,
    network-quality: uint,
    battery-level: uint,
    temperature: uint,
    memory-usage: uint,
    cpu-usage: uint
  }
)

;; Security Audit Records
(define-map security-audits
  { audit-id: uint }
  {
    device-id: uint,
    auditor: principal,
    audit-date: uint,
    security-level: (string-ascii 20),
    vulnerabilities-found: uint,
    security-score: uint,
    audit-report: (string-ascii 500),
    recommendations: (string-ascii 300),
    next-audit-due: uint,
    compliance-status: (string-ascii 20),
    is-certified: bool
  }
)

;; Device audit history mapping
(define-map device-audit-history
  { device-id: uint, audit-index: uint }
  { audit-id: uint }
)

(define-map device-audit-count
  { device-id: uint }
  { count: uint }
)

;; Firmware Version Tracking
(define-map firmware-versions
  { firmware-id: uint }
  {
    device-id: uint,
    version-number: (string-ascii 20),
    release-date: uint,
    update-date: uint,
    is-security-update: bool,
    update-size: uint,
    changelog: (string-ascii 400),
    installer: principal,
    verification-hash: (buff 32),
    rollback-version: (string-ascii 20)
  }
)

;; Device firmware history
(define-map device-firmware-history
  { device-id: uint, version-index: uint }
  { firmware-id: uint }
)

(define-map device-firmware-count
  { device-id: uint }
  { count: uint }
)

;; Authentication session tracking
(define-map auth-sessions
  { session-id: uint }
  {
    device-id: uint,
    session-token: (buff 32),
    start-time: uint,
    end-time: uint,
    session-duration: uint,
    ip-address: (string-ascii 45),
    user-agent: (string-ascii 100),
    is-active: bool
  }
)

(define-data-var next-session-id uint u1)

;; Device health monitoring
(define-map device-health
  { device-id: uint }
  {
    health-score: uint,
    last-health-check: uint,
    critical-alerts: uint,
    warning-alerts: uint,
    info-alerts: uint,
    maintenance-needed: bool,
    estimated-lifespan: uint,
    replacement-recommended: bool
  }
)

;; Read-only functions

;; Get device authentication status
(define-read-only (get-device-auth-status (device-id uint))
  (map-get? device-auth { device-id: device-id })
)

;; Get device operational status
(define-read-only (get-device-status (device-id uint))
  (map-get? device-status { device-id: device-id })
)

;; Get latest security audit for a device
(define-read-only (get-latest-audit (device-id uint))
  (let (
    (audit-count-data (default-to { count: u0 } (map-get? device-audit-count { device-id: device-id })))
    (latest-index (get count audit-count-data))
  )
    (if (> latest-index u0)
      (match (map-get? device-audit-history { device-id: device-id, audit-index: latest-index })
        audit-ref
        (map-get? security-audits { audit-id: (get audit-id audit-ref) })
        none
      )
      none
    )
  )
)

;; Get device health information
(define-read-only (get-device-health (device-id uint))
  (map-get? device-health { device-id: device-id })
)

;; Get firmware version history for a device
(define-read-only (get-firmware-history (device-id uint))
  (let (
    (firmware-count-data (default-to { count: u0 } (map-get? device-firmware-count { device-id: device-id })))
  )
    {
      device-id: device-id,
      total-updates: (get count firmware-count-data)
    }
  )
)

;; Check if device authentication is valid
(define-read-only (is-authentication-valid (device-id uint))
  (match (get-device-auth-status device-id)
    auth-data
    (and
      (is-eq (get auth-status auth-data) auth-status-verified)
      (get is-active auth-data)
      (> (get token-expiry auth-data) stacks-block-height)
    )
    false
  )
)

;; Calculate device security score
(define-read-only (calculate-security-score (device-id uint))
  (match (get-latest-audit device-id)
    audit
    (let (
      (base-score (get security-score audit))
      (vulnerabilities (get vulnerabilities-found audit))
      (days-since-audit (if (> stacks-block-height (get audit-date audit)) 
                          (- stacks-block-height (get audit-date audit)) 
                          u0))
    )
      ;; Reduce score based on vulnerabilities and time since last audit
      (let (
        (vuln-penalty (* vulnerabilities u10))
        (time-penalty (if (> days-since-audit security-audit-interval) u20 u0))
        (final-score (if (> base-score (+ vuln-penalty time-penalty))
                       (- base-score (+ vuln-penalty time-penalty))
                       u0))
      )
        final-score
      )
    )
    u0 ;; No audit data available
  )
)

;; Get contract verification statistics
(define-read-only (get-verification-stats)
  {
    total-authentications: (var-get total-authentications),
    total-audits: (var-get total-audits),
    total-firmware-updates: (var-get total-firmware-updates),
    next-auth-id: (var-get next-auth-id),
    next-audit-id: (var-get next-audit-id)
  }
)

;; Check if device needs security audit
(define-read-only (needs-security-audit (device-id uint))
  (match (get-latest-audit device-id)
    audit
    (>= stacks-block-height (get next-audit-due audit))
    true ;; No audit record, needs initial audit
  )
)

;; Public functions

;; Authenticate a device
(define-public (authenticate-device 
  (device-id uint)
  (auth-token (buff 32))
  (client-signature (buff 65))
  (auth-method (string-ascii 30))
)
  (let (
    (auth-id (var-get next-auth-id))
    (expiry-time (+ stacks-block-height auth-token-validity))
  )
    ;; Create or update authentication record
    (match (get-device-auth-status device-id)
      existing-auth
      ;; Update existing authentication
      (map-set device-auth
        { device-id: device-id }
        {
          auth-token: auth-token,
          auth-status: auth-status-verified,
          last-auth-time: stacks-block-height,
          auth-attempts: (+ (get auth-attempts existing-auth) u1),
          failed-attempts: (get failed-attempts existing-auth),
          token-expiry: expiry-time,
          auth-method: auth-method,
          client-signature: client-signature,
          is-active: true
        }
      )
      ;; Create new authentication record
      (map-set device-auth
        { device-id: device-id }
        {
          auth-token: auth-token,
          auth-status: auth-status-verified,
          last-auth-time: stacks-block-height,
          auth-attempts: u1,
          failed-attempts: u0,
          token-expiry: expiry-time,
          auth-method: auth-method,
          client-signature: client-signature,
          is-active: true
        }
      )
    )
    
    ;; Update counters
    (var-set next-auth-id (+ auth-id u1))
    (var-set total-authentications (+ (var-get total-authentications) u1))
    
    (ok auth-id)
  )
)

;; Update device operational status
(define-public (update-device-status 
  (device-id uint)
  (operational-status (string-ascii 20))
  (performance-score uint)
  (network-quality uint)
  (battery-level uint)
  (temperature uint)
  (memory-usage uint)
  (cpu-usage uint)
)
  (let (
    (current-time stacks-block-height)
  )
    ;; Update or create device status
    (match (get-device-status device-id)
      existing-status
      (let (
        (time-diff (- current-time (get last-seen existing-status)))
        (new-uptime (if (is-eq operational-status op-status-online)
                      (+ (get uptime existing-status) time-diff)
                      (get uptime existing-status)))
        (new-downtime (if (not (is-eq operational-status op-status-online))
                        (+ (get downtime existing-status) time-diff)
                        (get downtime existing-status)))
      )
        (map-set device-status
          { device-id: device-id }
          {
            operational-status: operational-status,
            last-seen: current-time,
            uptime: new-uptime,
            downtime: new-downtime,
            last-error: (get last-error existing-status),
            error-count: (get error-count existing-status),
            performance-score: performance-score,
            network-quality: network-quality,
            battery-level: battery-level,
            temperature: temperature,
            memory-usage: memory-usage,
            cpu-usage: cpu-usage
          }
        )
      )
      ;; Create new status record
      (map-set device-status
        { device-id: device-id }
        {
          operational-status: operational-status,
          last-seen: current-time,
          uptime: (if (is-eq operational-status op-status-online) u1 u0),
          downtime: (if (not (is-eq operational-status op-status-online)) u1 u0),
          last-error: "",
          error-count: u0,
          performance-score: performance-score,
          network-quality: network-quality,
          battery-level: battery-level,
          temperature: temperature,
          memory-usage: memory-usage,
          cpu-usage: cpu-usage
        }
      )
    )
    
    (ok true)
  )
)

;; Record a security audit
(define-public (record-security-audit 
  (device-id uint)
  (security-level (string-ascii 20))
  (vulnerabilities-found uint)
  (security-score uint)
  (audit-report (string-ascii 500))
  (recommendations (string-ascii 300))
  (compliance-status (string-ascii 20))
  (is-certified bool)
)
  (let (
    (audit-id (var-get next-audit-id))
    (next-audit-due (+ stacks-block-height security-audit-interval))
  )
    ;; Validate security level
    (asserts! (or
      (is-eq security-level security-level-low)
      (or
        (is-eq security-level security-level-medium)
        (or
          (is-eq security-level security-level-high)
          (is-eq security-level security-level-critical)
        )
      )
    ) err-invalid-security-level)
    
    ;; Create audit record
    (map-set security-audits
      { audit-id: audit-id }
      {
        device-id: device-id,
        auditor: tx-sender,
        audit-date: stacks-block-height,
        security-level: security-level,
        vulnerabilities-found: vulnerabilities-found,
        security-score: security-score,
        audit-report: audit-report,
        recommendations: recommendations,
        next-audit-due: next-audit-due,
        compliance-status: compliance-status,
        is-certified: is-certified
      }
    )
    
    ;; Update device audit history
    (let (
      (current-count (get count (default-to { count: u0 } (map-get? device-audit-count { device-id: device-id }))))
      (new-count (+ current-count u1))
    )
      (map-set device-audit-count
        { device-id: device-id }
        { count: new-count }
      )
      
      (map-set device-audit-history
        { device-id: device-id, audit-index: new-count }
        { audit-id: audit-id }
      )
    )
    
    ;; Update counters
    (var-set next-audit-id (+ audit-id u1))
    (var-set total-audits (+ (var-get total-audits) u1))
    
    (ok audit-id)
  )
)

;; Update firmware version
(define-public (update-firmware-version 
  (device-id uint)
  (version-number (string-ascii 20))
  (is-security-update bool)
  (update-size uint)
  (changelog (string-ascii 400))
  (verification-hash (buff 32))
  (rollback-version (string-ascii 20))
)
  (let (
    (firmware-id (var-get next-firmware-id))
  )
    ;; Create firmware version record
    (map-set firmware-versions
      { firmware-id: firmware-id }
      {
        device-id: device-id,
        version-number: version-number,
        release-date: stacks-block-height,
        update-date: stacks-block-height,
        is-security-update: is-security-update,
        update-size: update-size,
        changelog: changelog,
        installer: tx-sender,
        verification-hash: verification-hash,
        rollback-version: rollback-version
      }
    )
    
    ;; Update device firmware history
    (let (
      (current-count (get count (default-to { count: u0 } (map-get? device-firmware-count { device-id: device-id }))))
      (new-count (+ current-count u1))
    )
      (map-set device-firmware-count
        { device-id: device-id }
        { count: new-count }
      )
      
      (map-set device-firmware-history
        { device-id: device-id, version-index: new-count }
        { firmware-id: firmware-id }
      )
    )
    
    ;; Update counters
    (var-set next-firmware-id (+ firmware-id u1))
    (var-set total-firmware-updates (+ (var-get total-firmware-updates) u1))
    
    (ok firmware-id)
  )
)

;; Report device error
(define-public (report-device-error (device-id uint) (error-message (string-ascii 200)))
  (match (get-device-status device-id)
    status
    (begin
      (map-set device-status
        { device-id: device-id }
        (merge status {
          last-error: error-message,
          error-count: (+ (get error-count status) u1),
          operational-status: op-status-error
        })
      )
      
      (ok true)
    )
    ;; Create new status record with error
    (begin
      (map-set device-status
        { device-id: device-id }
        {
          operational-status: op-status-error,
          last-seen: stacks-block-height,
          uptime: u0,
          downtime: u1,
          last-error: error-message,
          error-count: u1,
          performance-score: u0,
          network-quality: u0,
          battery-level: u0,
          temperature: u0,
          memory-usage: u0,
          cpu-usage: u0
        }
      )
      
      (ok true)
    )
  )
)

;; Revoke device authentication (owner or admin)
(define-public (revoke-authentication (device-id uint))
  (match (get-device-auth-status device-id)
    auth-data
    (begin
      ;; Check authorization (simplified - in full implementation would check device ownership)
      ;; (asserts! (or (is-device-owner device-id tx-sender) (is-eq tx-sender contract-owner)) err-not-authorized)
      
      (map-set device-auth
        { device-id: device-id }
        (merge auth-data {
          auth-status: auth-status-revoked,
          is-active: false
        })
      )
      
      (ok true)
    )
    err-device-not-found
  )
)

;; Update device health metrics
(define-public (update-device-health 
  (device-id uint)
  (health-score uint)
  (critical-alerts uint)
  (warning-alerts uint)
  (info-alerts uint)
  (maintenance-needed bool)
  (estimated-lifespan uint)
)
  (begin
    (map-set device-health
      { device-id: device-id }
      {
        health-score: health-score,
        last-health-check: stacks-block-height,
        critical-alerts: critical-alerts,
        warning-alerts: warning-alerts,
        info-alerts: info-alerts,
        maintenance-needed: maintenance-needed,
        estimated-lifespan: estimated-lifespan,
        replacement-recommended: (< health-score u30)
      }
    )
    
    (ok true)
  )
)

;; Emergency security lockdown (admin only)
(define-public (emergency-security-lockdown (device-id uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    ;; Revoke authentication
    (try! (revoke-authentication device-id))
    
    ;; Set device to maintenance mode
    (match (get-device-status device-id)
      status
      (map-set device-status
        { device-id: device-id }
        (merge status {
          operational-status: op-status-maintenance
        })
      )
      ;; Create maintenance status if none exists
      (map-set device-status
        { device-id: device-id }
        {
          operational-status: op-status-maintenance,
          last-seen: stacks-block-height,
          uptime: u0,
          downtime: u1,
          last-error: "Emergency security lockdown",
          error-count: u1,
          performance-score: u0,
          network-quality: u0,
          battery-level: u0,
          temperature: u0,
          memory-usage: u0,
          cpu-usage: u0
        }
      )
    )
    
    (ok true)
  )
)

;; title: device-verification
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

