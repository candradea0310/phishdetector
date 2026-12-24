# phishdetector

![Tests](https://github.com/candradea0310/phishdetector/actions/workflows/tests.yml/badge.svg)

Herramienta de consola en Python para revisar si una URL o un correo (.eml) tiene señales de phishing. Da un puntaje de 0 a 100 y dice qué encontró.

La hice para practicar lo que estoy viendo para Security+ (SPF, DKIM, DMARC, typosquatting, etc.). No abre los links, solo analiza el texto.

## Uso

Necesita Python 3.9 o más. No usa librerías externas.

```
git clone https://github.com/candradea0310/phishdetector.git
cd phishdetector
pip install -e ".[dev]"

phishdetector url "http://paypa1.com/login"
phishdetector email samples/phishing_paypal.eml
phishdetector url "http://google.com@evil.tk" --json
```

También se puede correr sin instalar con `python -m phishdetector ...`.

Si el resultado es ALTO el programa sale con código 1.

## Ejemplo

```
$ phishdetector url "https://www.paypal.com.verify-account.xyz/login/update?session=8f7a9c"

url: https://www.paypal.com.verify-account.xyz/login/update?session=8f7a9c
------------------------------------------------------------
Puntaje: 65/100  #############.......  Nivel: ALTO

Indicadores encontrados:
  [ +25] 'paypal' en el subdominio
         Parece de paypal pero el dominio real es verify-account.xyz.
  [ +15] Palabras típicas de phishing
         La URL contiene: account, login, update, verify
  [ +10] TLD sospechoso (.xyz)
         .xyz es barato y se usa bastante en phishing.
  [ +10] Demasiados subdominios (4 puntos)
         Ej: login.banco.com.seguro.xyz
  [  +5] Guiones en el dominio
         Ej: seguridad-cuenta-banco.com
```

## Versión web

![phishdetector en el navegador](docs/web.png)

La carpeta `web/` tiene una versión visual para revisar links y correos .eml. Se puede pegar cualquier link (también sin `https://` o escrito como `hxxps://malo[.]com`) o un mensaje con varios. Usa [Pyodide](https://pyodide.org) para correr este mismo código Python dentro del navegador, así que da el mismo puntaje que la consola. El link o correo no se envía a ningún lado.

Para probarla en tu computadora, desde la carpeta del proyecto:

```
python -m http.server
```

y abrir http://localhost:8000/web/. Necesita internet para descargar Pyodide.

## Qué revisa

**URLs:** IP en vez de dominio, el truco del `@` (`http://google.com@evil.tk`), punycode (`xn--...`), homoglifos (`paypa1.com`), dominios parecidos a marcas usando distancia de Levenshtein (`interbanc.pe`), marcas en subdominios (`paypal.com.algo.xyz`), TLDs sospechosos, acortadores, URLs muy largas, puertos raros, palabras como login/verify y redirecciones dentro de la URL.

**Correos:** resultados de SPF, DKIM y DMARC en `Authentication-Results`, Reply-To y Return-Path distintos al From, nombre visible que finge ser una marca, asunto con urgencia, links donde el texto muestra un dominio y el href lleva a otro, las URLs del cuerpo y adjuntos peligrosos (.exe, .html, .iso, .docm...).

Para sacar el .eml en Gmail: abrir el correo, "Mostrar original", "Descargar original".

## Puntaje

Cada indicador suma puntos (un pass en SPF/DKIM/DMARC resta). El total se corta entre 0 y 100.

- 0 a 24: BAJO
- 25 a 49: MEDIO
- 50 a 100: ALTO

Los pesos los puse yo probando con ejemplos, así que se pueden ajustar.

## Tests

```
python -m pytest
```

Corren también con GitHub Actions en cada push.

## Limitaciones

- Es por reglas, así que tiene falsos positivos (`apply.com` sale parecido a `apple`) y se le pueden escapar dominios nuevos sin nada raro.
- No consulta VirusTotal, PhishTank ni WHOIS.
- La lista de marcas es corta (puse algunas peruanas como BCP, Interbank, Yape y SUNAT).
- Para sacar el dominio registrado uso una lista pequeña de sufijos (com.pe, gob.pe, co.uk...) y una regla general para otros países, en vez de la Public Suffix List.

## Pendiente

- Consultar VirusTotal
- Ver la antigüedad del dominio con WHOIS
- Usar la Public Suffix List

## Licencia

MIT
