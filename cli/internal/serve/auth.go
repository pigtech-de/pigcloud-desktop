package serve

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
)

type Auth struct {
	User     string
	Password string
	NoAuth   bool
}

func (a Auth) Validate() error {
	if a.NoAuth {
		return nil
	}
	if a.User == "" || strings.Contains(a.User, ":") {
		return errors.New("the user name must be non-empty and must not contain a colon")
	}
	if a.Password == "" {
		return errors.New("the password is empty")
	}
	return nil
}

func Protect(next http.Handler, auth Auth) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsLoopbackHost(hostOnly(r.Host)) || crossSite(r) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		if !auth.NoAuth {
			user, password, ok := r.BasicAuth()
			if !ok || !sameSecret(user, auth.User) || !sameSecret(password, auth.Password) {
				w.Header().Set("WWW-Authenticate", `Basic realm="pigcloud", charset="UTF-8"`)
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func crossSite(r *http.Request) bool {
	if _, ok := r.Header["Origin"]; ok {
		return true
	}
	site, ok := r.Header["Sec-Fetch-Site"]
	return ok && (len(site) != 1 || (site[0] != "none" && site[0] != "same-origin"))
}

func sameSecret(given, want string) bool {
	a, b := sha256.Sum256([]byte(given)), sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func hostOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
}

func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func LoopbackPort(addr string) (int, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("--addr %q is not host:port: %w", addr, err)
	}
	if host != "127.0.0.1" && !strings.EqualFold(host, "localhost") {
		return 0, fmt.Errorf("--addr %q is not a loopback address; pigcloud serves only to programs on this computer, use 127.0.0.1", addr)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 {
		return 0, fmt.Errorf("--addr %q has no valid port", addr)
	}
	return port, nil
}

func NewPassword() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func ReadPasswordFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil {
		return "", err
	} else if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is readable by other users; restrict it with chmod 600 %s", path, path)
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return "", err
	}
	password := strings.TrimRight(string(data), "\r\n")
	if password == "" {
		return "", fmt.Errorf("%s holds no password", path)
	}
	return password, nil
}
