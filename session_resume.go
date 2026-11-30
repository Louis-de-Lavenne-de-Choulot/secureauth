package secureauth
import("crypto/sha256";"encoding/hex";"net/http")
func(sa *SecureAuth) handleSessionContext(w http.ResponseWriter,r *http.Request,sess *sessionInfo){
 if sess==nil||sess.TOTPPending{http.Error(w,"reauthentication required",401);return}
 roles,err:=sa.rolesOfUser(sess.UserID)
 if err!=nil{http.Error(w,"role lookup failed",500);return}
 if roles==nil{roles=[]string{}}
 fingerprint:=sha256.Sum256([]byte("sealspace:resume:v1:"+sess.SessionID))
 w.Header().Set("Cache-Control","no-store")
 writeJSON(w,200,map[string]interface{}{"username":sess.UserID,"fingerprint":hex.EncodeToString(fingerprint[:]),"roles":roles})
}
