package secureauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

var (
	tblDeviceKeys       = "_secureauth_device_keys_9f3a"
	tblDeviceChallenges = "_secureauth_device_challenges_9f3a"
)

const (
	deviceChallengeTTL = 60 * time.Second
	deviceSessionTTL   = 30 * 24 * time.Hour
	maxDevicesPerUser  = 16
)

// deviceKeyID derives the stable device identifier from the raw SPKI bytes.
func deviceKeyID(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

func parseDevicePublicKey(b64 string) (*ecdsa.PublicKey, []byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) == 0 || len(raw) > 512 {
		return nil, nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return nil, nil, err
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, nil, err
	}
	return pub, raw, nil
}

func (sa *SecureAuth) handleDeviceRegister(w http.ResponseWriter, r *http.Request, sess *sessionInfo) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PublicKey string `json:"publicKey"`
		Label     string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	pub, spki, err := parseDevicePublicKey(req.PublicKey)
	if err != nil || pub == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	deviceID := deviceKeyID(spki)

	var existing string
	err = sa.db.QueryRow(
		`SELECT user_id FROM `+tblDeviceKeys+` WHERE device_id = $1`, deviceID,
	).Scan(&existing)
	if err != nil {
		var count int
		if err := sa.db.QueryRow(
			`SELECT COUNT(*) FROM `+tblDeviceKeys+` WHERE user_id = $1`, sess.UserID,
		).Scan(&count); err != nil || count >= maxDevicesPerUser {
			http.Error(w, "device limit reached", http.StatusConflict)
			return
		}
	}

	label := req.Label
	if len(label) > 128 {
		label = label[:128]
	}
	_, err = sa.db.Exec(
		`INSERT INTO `+tblDeviceKeys+` (device_id, user_id, public_key, label, created_at, last_used_at)
		 VALUES ($1, $2, $3, $4, now(), now())
		 ON CONFLICT (device_id) DO UPDATE
		 SET user_id = EXCLUDED.user_id, public_key = EXCLUDED.public_key,
		     label = EXCLUDED.label, last_used_at = now()`,
		deviceID, sess.UserID, spki, label,
	)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sa.appendAudit(sess.UserID, "device-register", deviceID, "allow", sa.clientIP(r), label)
	writeJSON(w, http.StatusOK, map[string]string{"deviceId": deviceID})
}

func (sa *SecureAuth) handleDeviceLoginInit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := sa.clientIP(r)
	if !sa.rl.allow("device-init-ip:"+ip, 10, 1.0/60.0) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	var req struct {
		PublicKey string `json:"publicKey"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	pub, _, err := parseDevicePublicKey(req.PublicKey)
	if err != nil || pub == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	raw, _ := base64.StdEncoding.DecodeString(req.PublicKey)
	deviceID := deviceKeyID(raw)
	var userID string
	err = sa.db.QueryRow(
		`SELECT user_id FROM `+tblDeviceKeys+` WHERE device_id = $1`, deviceID,
	).Scan(&userID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown_device"})
		return
	}
	challenge := randomBytes(32)
	id := hex.EncodeToString(randomBytes(32))
	_, err = sa.db.Exec(
		`INSERT INTO `+tblDeviceChallenges+` (id, user_id, device_id, challenge, created_at, expires_at)
		 VALUES ($1, $2, $3, $4, now(), now() + $5::interval)`,
		id, userID, deviceID, challenge, "60 seconds",
	)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"challengeId": id,
		"challenge":   base64.StdEncoding.EncodeToString(challenge),
	})
}

func (sa *SecureAuth) handleDeviceLoginFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := sa.clientIP(r)
	if !sa.rl.allow("device-finish-ip:"+ip, 10, 1.0/60.0) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	var req struct {
		ChallengeID string `json:"challengeId"`
		Signature   string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var userID string
	var deviceID string
	var challenge []byte
	var expires time.Time
	err := sa.db.QueryRow(
		`SELECT user_id, device_id, challenge, expires_at
		 FROM `+tblDeviceChallenges+` WHERE id = $1`, req.ChallengeID,
	).Scan(&userID, &deviceID, &challenge, &expires)
	if err != nil || time.Now().After(expires) {
		_, _ = sa.db.Exec(`DELETE FROM `+tblDeviceChallenges+` WHERE id = $1`, req.ChallengeID)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_challenge"})
		return
	}
	_, _ = sa.db.Exec(`DELETE FROM `+tblDeviceChallenges+` WHERE id = $1`, req.ChallengeID)

	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || len(sig) == 0 || len(sig) > 256 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_signature"})
		return
	}
	var pubKey []byte
	err = sa.db.QueryRow(
		`SELECT public_key FROM `+tblDeviceKeys+` WHERE device_id = $1 AND user_id = $2`,
		deviceID, userID,
	).Scan(&pubKey)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown_device"})
		return
	}
	parsed, err := x509.ParsePKIXPublicKey(pubKey)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown_device"})
		return
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unkkown_device"})
		return
	}
	digest := sha256.Sum256(challenge)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		sa.appendAudit(userID, "device-login", deviceID, "deny", ip, "bad signature")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_signature"})
		return
	}
	_, _ = sa.db.Exec(
		`UPDATE `+tblDeviceKeys+` SET last_used_at = now() WHERE device_id = $1`, deviceID,
	)

	sessionID := hex.EncodeToString(randomBytes(32))
	sessionKey := randomBytes(32)
	sessionKeyEnc, err := sa.seal(sessionKey, aadSessionKey)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	clear(sessionKey)
	csrfToken, csrfCookie := sa.newCSRF(sessionID)
	expiresAt := time.Now().Add(deviceSessionTTL)
	_, err = sa.db.Exec(
		`INSERT INTO `+tblSessions+`
		 (session_id, user_id, session_key_ciphertext, csrf_token,
		  created_at, expires_at, totp_pending)
		 VALUES ($1, $2, $3, $4, $5, $6, FALSE)`,
		sessionID, userID, sessionKeyEnc, csrfToken, time.Now().UTC(), expiresAt,
	)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "secureauth_session", Value: sessionID, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Expires: expiresAt,
	})
	http.SetCookie(w, &http.Cookie{
		Name: "secureauth_csrf", Value: csrfCookie, Path: "/",
		Secure: true, HttpOnly: false, SameSite: http.SameSiteLaxMode,
		Expires: expiresAt,
	})
	sa.appendAudit(userID, "device-login", deviceID, "allow", ip, "")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"sessionId": sessionID,
		"csrfToken": csrfToken,
		"deviceId":  deviceID,
	})
}
}

func (sa *SecureAuth) handleDeviceList(w http.ResponseWriter, r *http.Request, sess *sessionInfo) {
    if r.Method != http.MethodGet {
        http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        return
    }
    rows, err := sa.db.Query(
        `SELECT device_id, label, created_at, last_used_at
         FROM `+tblDeviceKeys+` WHERE user_id = $1
         ORDER BY last_used_at DESC NULLS LAST`, sess.UserID,
    )
    if err != nil {
        http.Error(w, "internal error", http.StatusInternalServerError)
        return
    }
    defer rows.Close()
    type deviceEntry struct {
        DeviceID   string `json:"deviceId"`
        Label      string `json:"label"`
        CreatedAt  string `json:"createdAt"`
        LastUsedAt string `json:"lastUsedAt"`
    }
    devices := []deviceEntry{}
    for rows.Next() {
        var d deviceEntry
        var label sql.NullString
        var createdAt time.Time
        var lastUsed sql.NullTime
        if err := rows.Scan(&d.DeviceID, &label, &createdAt, &lastUsed); err != nil {
            http.Error(w, "internal error", http.StatusInternalServerError)
            return
        }
        d.Label = label.String
        d.CreatedAt = createdAt.Format(time.RFC3339)
        d.LastUsedAt = lastUsed.Time.Format(time.RFC3339)
        devices = append(devices, d)
    }
    writeJSON(w, http.StatusOK, map[string]interface{}{"devices": devices})
}

func (sa *SecureAuth) handleDeviceRotate(w http.ResponseWriter, r *http.Request, sess *sessionInfo) {
    if r.Method != http.MethodPost {
        http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        return
    }
    var req struct {
        OldDeviceID string `json:"oldDeviceId"`
        PublicKey   string `json:"publicKey"`
        Label       string `json:"label"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        http.Error(w, "bad request", http.StatusBadRequest)
        return
    }
    pub, spki, err := parseDevicePublicKey(req.PublicKey)
    if err != nil || pub == nil {
        http.Error(w, "bad request", http.StatusBadRequest)
        return
    }
    newID := deviceKeyID(spki)
    label := req.Label
    if len(label) > 128 {
        label = label[:128]
    }
    res, err := sa.db.Exec(
        `UPDATE `+tblDeviceKeys+`
         SET device_id = $1, public_key = $2, label = $3, last_used_at = now()
         WHERE device_id = $4 AND user_id = $5`,
        newID, spki, label, req.OldDeviceID, sess.UserID,
    )
    if err != nil {
        http.Error(w, "internal error", http.StatusInternalServerError)
        return
    }
    if n, _ := res.RowsAffected(); n == 0 {
        writeJSON(w, http.StatusConflict, map[string]string{"error": "unknown_device"})
        return
    }
    sa.appendAudit(sess.UserID, "device-rotate", req.OldDeviceID+"->"+newID, "allow", sa.clientIP(r), label)
    writeJSON(w, http.StatusOK, map[string]string{"deviceId": newID})
}

func (sa *SecureAuth) handleDeviceRevoke(w http.ResponseWriter, r *http.Request, sess *sessionInfo) {
    if r.Method != http.MethodPost {
        http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        return
    }
    var req struct {
        DeviceID string `json:"deviceId"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.DeviceID == "" {
        http.Error(w, "bad request", http.StatusBadRequest)
        return
    }
    res, err := sa.db.Exec(
        `DELETE FROM `+tblDeviceKeys+` WHERE device_id = $1 AND user_id = $2`,
        req.DeviceID, sess.UserID,
    )
    if err != nil {
        http.Error(w, "internal error", http.StatusInternalServerError)
        return
    }
    if n, _ := res.RowsAffected(); n == 0 {
        writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_device"})
        return
    }
    sa.appendAudit(sess.UserID, "device-revoke", req.DeviceID, "allow", sa.clientIP(r), "")
    writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
