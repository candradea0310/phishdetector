# listas que usa el detector

# TLDs baratos/gratis que se ven mucho en phishing
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work",
    "click", "link", "country", "kim", "loan", "men", "review", "rest",
    "fit", "cam", "icu", "buzz", "monster", "cyou", "sbs", "quest", "support",
}

# marca -> dominios oficiales
KNOWN_BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "gmail.com", "google.com.pe", "google.es", "google.com.mx",
               "google.com.ar", "google.com.co", "google.cl"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com",
                  "microsoftonline.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.es", "amazon.com.mx", "amazon.com.br", "amazon.co.uk"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com", "github.blog", "githubusercontent.com"],
    "viabcp": ["viabcp.com"],
    "interbank": ["interbank.pe"],
    "bbva": ["bbva.pe", "bbva.com"],
    "scotiabank": ["scotiabank.com.pe"],
    "yape": ["yape.com.pe"],
    "sunat": ["sunat.gob.pe"],
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc",
}

SUSPICIOUS_WORDS = {
    "login", "signin", "verify", "verificar", "account", "cuenta", "update",
    "actualizar", "secure", "seguridad", "banking", "confirm", "confirmar",
    "password", "contrasena", "suspend", "suspendida", "unlock", "wallet",
}

# para el asunto del correo
URGENCY_WORDS = {
    "urgente", "inmediato", "inmediatamente", "suspendida", "suspendido",
    "bloqueada", "bloqueado", "verifique", "verifica", "último aviso",
    "ultimo aviso", "acción requerida", "accion requerida", "expira",
    "urgent", "immediately", "suspended", "locked", "verify", "action required",
    "final notice", "expires", "premio", "ganaste", "winner",
}

# sufijos de dos niveles (sunat.gob.pe, bbc.co.uk...)
MULTI_LEVEL_SUFFIXES = {
    "com.pe", "gob.pe", "edu.pe", "org.pe", "net.pe",
    "co.uk", "org.uk", "com.ar", "com.mx", "com.br", "com.co", "com.au",
}

# para paises que no estan arriba: empresa.co.jp, algo.gob.cl...
SECOND_LEVEL_LABELS = {"com", "co", "org", "net", "gob", "gov", "edu", "ac", "go"}

# aca cada subdominio es de una persona distinta (usuario.github.io)
HOSTING_SUFFIXES = {
    "github.io", "gitlab.io", "web.app", "firebaseapp.com", "netlify.app",
    "vercel.app", "pages.dev", "workers.dev", "blogspot.com", "weebly.com",
    "wixsite.com", "herokuapp.com", "onrender.com",
}

# homoglifos: paypa1 -> paypal, g00gle -> google
HOMOGLYPHS = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "$": "s",
    "@": "a",
}
