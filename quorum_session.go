package secureauth

import (
 "crypto/sha256"
 "errors"
 "net/http"
 "time"
)

// QuorumSession binds a temporary grant to an existing authenticated session.
// It never exposes raw session credentials or grants a role.
func(sa *SecureAuth) QuorumSession(r *http.Request)(string,[32]byte,error){
 sess,err:=sa.loadSessionInfo(r)
 if err!=nil||sess.TOTPPending{return "",[32]byte{},errors.New("verified session required")}
 defer clear(sess.Key)
 ok,err:=sa.QuorumSuperAdmin(sess.UserID)
 if err!=nil||!ok{return "",[32]byte{},errors.New("SuperAdmin required")}
 return sess.UserID,sha256.Sum256([]byte("corp-quorum-session:v1:"+sess.SessionID)),nil
}

func(sa *SecureAuth) QuorumSuperAdmin(user string)(bool,error){
 return sa.userHasRole(user,"SuperAdmin")
}

// ConfirmQuorumTOTP requires a fresh, unused code even for an existing session.
func(sa *SecureAuth) ConfirmQuorumTOTP(r *http.Request,code string)bool{
 user,_,err:=sa.QuorumSession(r);if err!=nil||len(code)!=6{return false}
 if !sa.rl.allow("corp-quorum-totp:"+user,5,1.0/60.0){return false}
 var sealed []byte
 err=sa.db.QueryRowContext(r.Context(),`SELECT totp_secret FROM `+tblUsers+` WHERE username=$1 AND totp_enabled=TRUE`,user).Scan(&sealed)
 if err!=nil{return false}
 raw,err:=sa.totpOpenSecret(sealed);if err!=nil{return false};defer clear(raw)
 step,ok:=totpVerify(raw,code,time.Now());return ok&&sa.recordTOTPStep(user,step)
}
