package secureauth
import("encoding/base64";"net/http")
// Public encryption keys and usernames only. Administrative account details
// remain behind user.read; ordinary members need this directory to share EDPs.
func(sa *SecureAuth) handleUserDirectory(w http.ResponseWriter,r *http.Request,sess *sessionInfo){
 if sess==nil||sess.TOTPPending{http.Error(w,"unauthorized",401);return}
 rows,err:=sa.db.Query(`SELECT username,rsa_public_key FROM `+tblUsers+` ORDER BY username`)
 if err!=nil{http.Error(w,"internal error",500);return};defer rows.Close()
 users:=[]map[string]string{}
 for rows.Next(){var name string;var pub []byte;if rows.Scan(&name,&pub)!=nil{http.Error(w,"internal error",500);return};users=append(users,map[string]string{"username":name,"rsa_public_key":base64.StdEncoding.EncodeToString(pub)})}
 if rows.Err()!=nil{http.Error(w,"internal error",500);return}
 w.Header().Set("Cache-Control","no-store");writeJSON(w,200,map[string]interface{}{"users":users})
}
