# Aprendizaje y arquitectura

## 1. Un conector por fuente

Las fuentes no hablan el mismo idioma: Spamhaus publica un JSON por línea con redes CIDR,
OpenPhish publica una URL por línea y PhishTank publica un JSON comprimido. Un conector es
la ficha que traduce cada formato: identifica la fuente, su URL, su TTL, el parser y su
nivel de confianza.

El cliente HTTP descarga los bytes; el parser del conector los transforma en un índice
común de IP, redes, dominios y URL. Dos conectores pueden compartir parser si publican el
mismo formato. CISA KEV usa el mismo mecanismo de descarga y caché, pero devuelve un
conjunto de identificadores CVE, no de indicadores. NVD usa otra ruta porque su API recibe
una fecha inicial, una final y paginación.

La ventaja: al cambiar un proveedor, normalmente solo cambia su conector y sus pruebas.
Las reglas de coincidencia, los comandos y los formatos de salida no necesitan conocer
el formato que publicó ese proveedor.

## 2. Qué guarda la caché y cuándo vence

El TTL es cuánto tiempo consideramos vigente una copia. Cada fuente tiene un archivo
`raw` con los bytes descargados y un `meta.json` con la hora de la última comprobación
y, si el servidor los ofrece, `ETag` o `Last-Modified`.

1. **Sin copia:** `update` descarga, valida el contenido y guarda la respuesta.
2. **Copia vigente:** se reutiliza sin pedir el feed otra vez.
3. **Copia vencida:** el cliente envía el ETag o la fecha si los conoce. Con una respuesta
   HTTP 304 los bytes quedan iguales y se renueva la hora; con una respuesta 200 válida,
   se guarda una copia nueva.
4. **Error:** se conserva la última copia usable. Aparece como vencida o, si no hay una
   copia legible, como no disponible. Cada fuente tiene su propio estado.

Por ejemplo, si CERT.pl se actualizó a las 10:00, su TTL de una hora evita otra descarga
a las 10:15. Después de las 11:00, el próximo `update` intenta revalidar. `check` no
descarga nada: solo lee la caché, incluso si está vencida, e informa esa cobertura.

## 3. Cómo se calcula el veredicto

Primero se normaliza la entrada. Una IP puede coincidir con una dirección exacta o
pertenecer a una red CIDR. Para `a.example.org` se busca el dominio y sus padres.
Para una URL se busca la URL exacta normalizada y también su host. El programa no
abre la URL ni resuelve el dominio.

| Coincidencias | Veredicto |
| --- | --- |
| Al menos una fuente de confianza alta: Spamhaus DROP, OpenPhish, PhishTank, CERT.pl o Emerging Threats | Malicioso (`malicious`) |
| Solo hay coincidencias con CINS o nodos de salida de Tor | Sospechoso (`suspicious`) |
| No hay coincidencias en las copias disponibles | Sin datos (`no data`) |

Por ejemplo, si una IP aparece en Tor y en Spamhaus DROP, el veredicto es malicioso y
se listan las dos fuentes. Una coincidencia con solo Tor es contexto: no demuestra
actividad maliciosa. Sin datos tampoco significa «seguro»: mirá si las fuentes están
vigentes antes de decidir. No hay una puntuación numérica ni un bloqueo automático.
El orden CVSS y la marca KEV del comando `cves` son un informe aparte; no modifican
el veredicto de un indicador.
