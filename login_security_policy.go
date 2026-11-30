package secureauth

import (
    "log"
    "net/http"
    "time"
)

func (sa *SecureAuth) enforceLoginLockout(w http.ResponseWriter, r *http.Request, username string) bool {
    attempts, window := 5, 15*time.Minute
    if sa.loginSecurityPolicy != nil {
        var err error
        attempts, window, err = sa.loginSecurityPolicy(r.Context())
        if err != nil {
            log.Printf("secureauth: login security policy unavailable: %v", err)
            http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
            return false
        }
    }
    if attempts < 3 || attempts > 20 || window < time.Minute || window > 24*time.Hour {
        http.Error(w, "invalid security policy", http.StatusServiceUnavailable)
        return false
    }

    // The audit timestamp is TIMESTAMPTZ in the current schema, but some
    // existing installations have a TEXT column. Cast both sides explicitly
    // so COALESCE and comparisons have one PostgreSQL timestamp type.
    var failures int
    err := sa.db.QueryRowContext(r.Context(), `
        SELECT count(*)
        FROM `+tblAudit+` AS failed
        WHERE failed.user_id = $1
          AND failed.action = 'login2'
          AND failed.result = 'deny'
          AND failed.timestamp::timestamptz > $2::timestamptz
          AND failed.timestamp::timestamptz > COALESCE((
              SELECT max(success.timestamp::timestamptz)
              FROM `+tblAudit+` AS success
              WHERE success.user_id = $1
                AND success.action = 'login2'
                AND success.result = 'allow'
          ), 'epoch'::timestamptz)
    `, username, time.Now().Add(-window)).Scan(&failures)
    if err != nil {
        log.Printf("secureauth: login lockout audit query failed: %v", err)
        http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
        return false
    }
    if failures >= attempts {
        http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
        return false
    }
    return true
}
