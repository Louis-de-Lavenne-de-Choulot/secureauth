package secureauth

import (
 "context"
 "fmt"
 "net/http"
)

type verifiedBootstrapOwnerKey struct{}

// WithVerifiedBootstrapOwner is for a trusted embedding server only, after
// verification of its own email/tenant capability. No HTTP header enables it.
func WithVerifiedBootstrapOwner(r *http.Request,username string)*http.Request{
 return r.WithContext(context.WithValue(r.Context(),verifiedBootstrapOwnerKey{},username))
}

// AuthenticatedUser returns only a verified, non-TOTP-pending session identity.
// It exposes no session key, cookie or CSRF secret to the embedding server.
func(sa *SecureAuth) AuthenticatedUser(r *http.Request)(string,error){
 session,err:=sa.loadSessionInfo(r);if err!=nil{return "",err}
 if session.TOTPPending{return "",fmt.Errorf("two-factor authentication pending")}
 return session.UserID,nil
}
