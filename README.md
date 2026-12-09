# Atlas Kolm3na de Complejidad Cibernética (KCRCI)

Globo interactivo del **Índice Kolm3na de Resiliencia Cibernética Compleja (KCRCI)**, un indicador exploratorio
del laboratorio informal 0rnitorrinco Labs, derivado del modelo Kolm3na del libro
[*Más Carbono, Menos Silicio – Cuaderno uno*](https://fgreyv.github.io/mas-carbono-menos-silicio/).

**Sitio:** https://fgreyv.github.io/kolm3na-atlas/

Sitio estático (HTML/CSS/JS sin build). Globe.gl y las fronteras van **dentro del repositorio** (`vendor/`, `data/`),
así que el globo no depende de CDNs. Solo los feeds públicos (CISA KEV y Cloudflare Status) se consultan en línea,
con instantáneas del repositorio como respaldo.

## Fórmula

```
Base   = (0,55 · NCSI + 0,40 · GCI2024) / 0,95
KCRCI  = max(0, Base − P_plataforma − P_amenazas)

P_amenazas   = min(8, 0,15 · KEV30 + 0,35 · KEVransom30)                 global (CISA KEV)
P_plataforma = min(4, Σ impacto de incidentes Cloudflare sin resolver)     global
             + min(3, Σ estado de los PoPs Cloudflare del país)            local
  impacto incidente: none 0,5 · minor 1 · major 2 · critical 3
  estado PoP: major_outage 1 · partial_outage 0,5 · degraded_performance 0,25 · under_maintenance 0
```

- **El 5 % restante** no se asigna a ninguna fuente: 55/40 se renormaliza dividiendo por 0,95
  (= 57,9 % NCSI, 42,1 % GCI) para que la base quede en 0–100. Queda reservado para un componente futuro.
- **Parcial:** si falta NCSI o GCI verificado, la base es el componente disponible y el país se marca “parcial”
  (tono translúcido en el globo; no entra al top mundial). Si faltan ambos: “sin dato”. **Nunca se estiman valores.**
- **KEV** (vulnerabilidades explotadas activamente) no está geolocalizado: la penalización es igual para todos los
  países y mide el clima global de explotación.
- **Señal vs. ruido:** KEV añadidas en 30 días y con ransomware conocido = señal; total histórico del catálogo = ruido de
  fondo. Incidentes Cloudflare sin resolver y PoPs caídos = señal; mantenimientos = ruido (no penalizan);
  incidentes resueltos en 7 días = contexto.
- ITU publica niveles (tiers), no rankings, y no respalda rankings alternativos. El KCRCI no es una métrica oficial.

## Datos y verificación

| Archivo | Contenido | Origen |
|---|---|---|
| `data/ncsi.json` | rank, puntaje NCSI y DDL de 162 países | https://ncsi.ega.ee/ncsi-index/ (extraído por el script; recuperado 2026-12-09) |
| `data/gci2024_profiles.json` | pilares GCI 2024 (máx. 20 c/u) de 60 países, con página del PDF | Perfiles de país del informe ITU GCI 2024, https://www.itu.int/dms_pub/itu-d/opb/hdb/D-HDB-GCI.01-2024-PDF-E.pdf |
| `data/rankings.json` | unión NCSI + GCI por ISO3 (lo lee la página) | generado por el script |
| `data/kev.json` | instantánea KEV (campos usados) | CISA |
| `data/cloudflare-*.json` | instantánea de summary e incidents | cloudflarestatus.com |
| `data/countries.geojson` | fronteras 1:110m simplificadas | Natural Earth v5.1.2 (dominio público) |
| `data/iso3166.json` | tabla ISO 3166 alfa-2 / alfa-3 | lukes/ISO-3166-Countries-with-Regional-Codes |

**GCI 2024:** el informe muestra los perfiles como imágenes; los pilares se transcribieron a mano (9-dic-2026) y cada
puntaje total (= suma de pilares, metodología ITU p. 132) se contrastó con el nivel de la lista global del informe.
Todos coinciden excepto **Alemania** (suma 93,84 frente a T1 ≥ 95 en la lista; se usa la suma y se marca). **El Salvador**:
el informe trae por error el perfil de Sierra Leona (aviso de ITU); se usa el total 37,30 del perfil corregido publicado
por ITU (`.../GCIv5/CountryProfiles/SLV.SVG`).
Países con GCI transcrito: ARG BOL BRA CHL COL ECU GUY PRY PER SUR URY VEN MEX CAN USA CRI PAN GTM HND SLV NIC DOM CUB
ESP PRT FRA DEU GBR EST ITA NLD FIN POL CHE UKR BEL SWE NOR DNK IRL GRC RUS ISR JPN KOR SGP IND CHN AUS NZL IDN VNM
SAU ARE EGY MAR ZAF NGA KEN SLE. El resto de países tiene GCI = `null` (“sin dato”) hasta que se transcriba.

**NCSI:** sin dato para Paraguay, Guyana, Israel, Rusia, El Salvador y Viet Nam (no figuran en el ranking público).

Para agregar un país al GCI: abre el perfil en el PDF, copia los cinco pilares en `data/gci2024_profiles.json`
(orden: legal, técnico, organizacional, desarrollo de capacidades, cooperación), indica `tier` y `page`, y ejecuta
`python3 scripts/update_atlas_data.py --only merge`.

## Feeds en línea y CORS (probado 2026-12-09)

| Feed | CORS | Uso en la página |
|---|---|---|
| CISA KEV `cisa.gov/.../known_exploited_vulnerabilities.json` | **no** envía `Access-Control-Allow-Origin` | se intenta primero; el navegador lo bloquea |
| CISA `cdn.jsdelivr.net/gh/cisagov/kev-data@main/...json` (espejo jsDelivr del repo oficial `cisagov/kev-data`) | `*` | fuente en línea efectiva (caché del CDN ≤ 12 h) |
| CISA `raw.githubusercontent.com/cisagov/kev-data/...` | `*` | **no se usa**: desde `*.github.io` el navegador reutiliza la conexión HTTP/2 de GitHub Pages (mismo certificado/IP) y recibe un 404 de Pages |
| `cloudflarestatus.com/api/v2/summary.json` e `incidents.json` | `*` | en línea |
| instantáneas `data/*.json` | mismo origen | respaldo si todo falla |

La página muestra la fuente usada (“en línea” o “instantánea”) y la hora de actualización (hora de Chile).

## Actualizar datos

```bash
python3 scripts/update_atlas_data.py            # NCSI + KEV + Cloudflare + rankings.json
python3 scripts/update_atlas_data.py --only kev # o ncsi | cloudflare | merge
git add data && git commit -m "Actualiza datos del atlas" && git push
```

Solo usa la biblioteca estándar de Python. No requiere credenciales.

### Refresco automático (pendiente)

No hay GitHub Actions todavía. Para agregarlo, crea `.github/workflows/update-data.yml` con un `schedule`
(p. ej. `cron: "0 10 * * *"`), `actions/checkout`, `actions/setup-python`, ejecuta el script y haz commit de `data/`
con `permissions: contents: write`. (Subir archivos de workflow con `gh` requiere el scope `workflow`.)

### Conectar más feeds

1. Agrega la fuente a `FEEDS` en `assets/app.js` como lista ordenada `[{url, label, live:true}, {url:'data/x.json', label:'instantánea', live:false}]`.
   La función `firstOk` prueba cada URL en orden y usa la primera que responde.
2. Añade el host a `connect-src` en la meta CSP de `index.html`. El host debe enviar CORS; si no, usa solo la instantánea.
3. Escribe una función de señales (como `kevSignals` / `cfSignals`) y súmala a la penalización en `compute()`;
   documenta el peso aquí.
4. Agrega la descarga de la instantánea en `scripts/update_atlas_data.py`.

Candidatos: Cloudflare Radar (requiere token: no ponerlo en el cliente), NVD/EPSS (`api.first.org/data/v1/epss`),
estados de AWS/Azure/GCP.

## Robustez

- `vendor/globe.gl-2.46.2.min.js` (MIT, incluye three.js); sin CDN.
- Sin WebGL, o si falla el globo, la página dibuja un mapa 2D SVG y la tabla sigue disponible (forzar con `?modo=2d`).
- CSP por meta (GitHub Pages no permite cabeceras propias), sin scripts en línea, sin cookies ni secretos.

## Licencias

Código: MIT. Textos: CC BY-NC-SA 4.0 (como el libro). Datos: según cada fuente (NCSI © e-Governance Academy; GCI © ITU;
KEV y Cloudflare Status, información pública). globe.gl © Vasco Asturiano (MIT, `vendor/globe.gl-LICENSE.txt`).
