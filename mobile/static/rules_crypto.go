package static

import (
	"fmt"
	"strings"
)

func (r *ruleCtx) crypto(c *call, name string) {
	a0 := c.arg(0)
	switch c.ref.sink {
	case apiCipherGet:
		alg, ok := a0.constStr()
		if !ok {
			return
		}
		parts := strings.Split(strings.ToUpper(alg), "/")
		text := "Cipher.getInstance(" + quote(alg) + ")"
		switch parts[0] {
		case "DES", "DESEDE", "TRIPLEDES", "RC4", "ARC4", "ARCFOUR", "RC2", "BLOWFISH":
			r.hit("crypto-weak-cipher", confHigh, text)
			return
		case "RSA":
			if len(parts) < 3 || !strings.Contains(parts[2], "OAEP") {
				r.hit("rsa-padding", confMed, text)
			}
			return
		case "AES":
			if len(parts) == 1 || parts[1] == "ECB" {
				h := r.hit("crypto-ecb", confHigh, text)
				// Wrapping one random key in ECB is a common, harmless construction.
				if u := r.has(apiCipherInit); u != nil {
					if n, ok := u.arg(0).constInt(); ok && (n == 3 || n == 4) {
						h.conf, h.sev, h.note = confLow, "low", "The cipher wraps keys, where ECB does little harm."
					}
				}
			}
		}
	case apiSSLContextGet:
		if s, ok := a0.constStr(); ok {
			switch strings.ToUpper(s) {
			case "SSL", "SSLV3", "SSLV2", "TLSV1", "TLSV1.1":
				r.hit("old-tls", confMed, "SSLContext.getInstance("+quote(s)+")")
			}
		}
	case apiDigestGet:
		if s, ok := a0.constStr(); ok && weakDigest(s) {
			r.hit("crypto-weak-hash-use", confHigh, "MessageDigest.getInstance("+quote(s)+")")
		}
	case apiDigestUpdate:
		if v := c.recv(); v != nil && weakDigest(v.s) && a0.taint()&tSecret != 0 {
			r.hit("crypto-weak-hash", confHigh, v.s+" of "+from(a0))
		}
	case apiIVSpec, apiGCMSpec:
		iv := a0
		if c.ref.sink == apiGCMSpec {
			iv = c.arg(1)
		}
		switch {
		case iv == nil:
		case iv.k == vArr && iv.s != "":
			r.hit("crypto-static-iv", confHigh, name+"("+show(iv)+")")
		case iv.tt&tWeakRand != 0 && iv.tt&tSafe == 0:
			r.weakRandom("used as an initialization vector", iv)
		}
	case apiKeySpec:
		r.key(c, a0, name)
	case apiPBEKey:
		if a0 != nil && (a0.k == vArr || a0.k == vStr && !a0.open) && a0.s != "" {
			r.hit("crypto-hardcoded-key", confHigh, "PBEKeySpec with the constant password "+quote(mask(a0.s)))
		}
		if salt := c.arg(1); salt != nil && salt.k == vArr && salt.s != "" {
			r.hit("weak-kdf", confHigh, "PBEKeySpec with a constant salt")
		}
		if n, ok := c.arg(2).constInt(); ok && n > 0 && n < 100000 {
			h := r.hit("weak-kdf", confHigh, fmt.Sprintf("PBEKeySpec with %d iterations", n))
			if n >= 10000 {
				h.sev = "low"
			}
		}
	case apiPBEParam:
		if salt := a0; salt != nil && salt.k == vArr && salt.s != "" {
			r.hit("weak-kdf", confHigh, "PBEParameterSpec with a constant salt")
		}
	case apiSecureSeed, apiSecureNew:
		if a0 == nil || len(c.params) == 0 {
			return
		}
		if n, ok := a0.constInt(); ok || a0.k == vArr && a0.s != "" || a0.tt&tClock != 0 {
			what := "the clock"
			if ok {
				what = hexLit(n)
			} else if a0.k == vArr {
				what = show(a0)
			}
			r.hit("seeded-secure-random", confHigh, name+"("+what+")")
		}
	case apiKeyGenInvalidate:
		if n, ok := a0.constInt(); ok && n == 0 {
			r.hit("biometric-enrolment", confHigh, "setInvalidatedByBiometricEnrollment(false)")
		}
	}
}

func weakDigest(s string) bool {
	switch strings.ToUpper(s) {
	case "MD5", "MD4", "MD2", "SHA1", "SHA-1", "SHA":
		return true
	}
	return false
}

func (r *ruleCtx) key(c *call, v *val, name string) {
	if v == nil {
		return
	}
	alg, _ := c.arg(len(c.params) - 1).constStr()
	kind := "key"
	if strings.HasPrefix(strings.ToUpper(alg), "HMAC") {
		kind = "HMAC key"
	}
	switch {
	case v.tt&tCert != 0:
		r.hit("cert-derived-key", confHigh, "the "+kind+" ("+nz(alg, "SecretKeySpec")+") is computed from "+from(v))
	case v.k == vArr && v.s != "":
		h := r.hit("crypto-hardcoded-key", confHigh, "constant "+nz(alg, "?")+" "+kind+" "+show(v))
		if strings.Trim(v.s, "\x00") == "" {
			h.note = "The key is all zeros."
		}
	case v.tt&tDevID != 0:
		h := r.hit("crypto-hardcoded-key", confHigh, "the "+kind+" is computed from "+from(v))
		h.sev, h.note = "medium", "Device identifiers are known to other apps and are not secret."
	case v.tt&tWeakRand != 0 && v.tt&tSafe == 0:
		r.weakRandom("used as an encryption "+kind, v)
	}
}
