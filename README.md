# Atlas Kolm3na de Complejidad Cibernética (KCRCI)

Globo interactivo del **Índice Kolm3na de Resiliencia Cibernética Compleja (KCRCI)** y de las **cuatro capacidades
ciber resilientes del modelo Kolm3na** (robustecimiento, adaptabilidad, conservación, antifragilidad), con la mirada
**Más Carbono, Menos Silicio**. Indicador exploratorio del laboratorio informal 0rnitorrinco Labs, derivado del libro
[*Más Carbono, Menos Silicio – Cuaderno uno*](https://fgreyv.github.io/mas-carbono-menos-silicio/).

**Sitio:** https://fgreyv.github.io/kolm3na-atlas/ · parámetros: `?capa=rob|ada|con|ant|carbono|silicio|balance|criticalidad`,
`?modo=2d`, `#CHL` (país inicial), `?kev=directo` (intenta cisa.gov; ver CORS).

Sitio estático sin build. Globe.gl y fronteras van en el repositorio (`vendor/`, `data/`): no depende de CDNs para dibujar.
Solo los feeds públicos (CISA KEV, Cloudflare Status) se consultan en línea, con instantáneas como respaldo.

## Cobertura (9-dic-2026)

| | Países |
|---|---|
| Con NCSI **y** GCI 2024 (KCRCI completo) | **160** |
| Solo GCI (parcial: no están en el ranking NCSI) | 34 — AFG, BLR, BRB, BRN, CAF, DMA, ERI, GAB, GMB, GNB, GRD, GUY, IRN, ISR, LKA, LSO, MWI, NAM, NPL, PRK, PRY, PSE, RUS, SDN, SLV, SOM, SSD, STP, SYR, THA, VCT, VNM, YEM, ZMB |
| Solo NCSI (parcial: ITU no los evalúa, no son Estados miembros de la UIT) | 2 — Kosovo (KOS), Palaos (PLW) |
| Total con algún dato | 196 (los 194 del GCI 2024 + KOS + PLW) |
| Polígonos sin dato (territorios no evaluados por ninguna fuente) | Groenlandia, Puerto Rico, Taiwán, Sahara Occidental, Malvinas, Nueva Caledonia, Tierras Australes Francesas, N. Chipre, Somalilandia |

Los 29 Estados pequeños que no tienen polígono a escala 1:110m (p. ej. Singapur, Malta, Barbados, Andorra) se muestran
como **puntos** clicables (coordenadas de etiqueta de Natural Earth 1:50m). Natural Earth marca Francia, Noruega y
Kosovo con `ISO_A3 = -99`; el atlas usa `ISO_A3_EH`/`ADM0_A3` (FRA, NOR, KOS), así que todos los países con datos
coinciden con su geometría (verificado: 0 sin coincidencia).

## Fórmulas

### KCRCI
```
Base   = (0,55 · NCSI + 0,40 · GCI2024) / 0,95
KCRCI  = max(0, Base − P_plataforma − P_amenazas)
P_amenazas   = min(8, 0,15 · KEV30 + 0,35 · KEVransom30)                 global (CISA KEV)
P_plataforma = min(4, Σ impacto de incidentes Cloudflare sin resolver)     global
             + min(3, Σ estado de los PoPs Cloudflare del país)            local
  impacto: none 0,5 · minor 1 · major 2 · critical 3
  PoP: major_outage 1 · partial_outage 0,5 · degraded_performance 0,25 · under_maintenance 0
```
- **El 5 % restante** no se asigna: 55/40 se renormaliza dividiendo por 0,95 (= 57,9 % NCSI, 42,1 % GCI).
- **Parcial:** falta NCSI o GCI → la base es el componente disponible; tono translúcido; fuera del top mundial.
  Sin ambos → “sin dato”. **Nunca se estiman valores.**
- **KEV no está geolocalizado:** P_amenazas es igual para todos los países.
- **Señal vs. ruido:** KEV de 30 días y con ransomware = señal; total histórico = ruido de fondo. Incidentes sin resolver y
  PoPs caídos = señal; mantenimientos = ruido (no penalizan); resueltos en 7 días = contexto.

### Capacidades Kolm3na y Más Carbono, Menos Silicio (`data/capabilities.json`)

> **Operacionalización propuesta por el atlas, no una afirmación del libro.** El libro define las capacidades; la
> asignación de indicadores nacionales a cada una es una propuesta revisable. NCSI y GCI miden compromisos y
> capacidades de los Estados, no la cultura de cada organización.

```
S_GCI(c)  = 100 · promedio(subindicadores GCI 2024 asignados a c)    (cada uno 0–1, Data360)
S_NCSI(c) = promedio(% de cumplimiento de los indicadores NCSI asignados a c)
Capacidad(c) = promedio(S_GCI, S_NCSI disponibles) − penalización(c)      (parcial si falta una fuente)
  Robustecimiento − P_amenazas · Conservación − P_plataforma · Adaptabilidad, Antifragilidad: sin penalización
Carbono, Silicio = igual, sin penalización
Balance carbono − silicio = Carbono − Silicio
Equilibrio adaptación − robustez = Adaptabilidad − Robustecimiento
```

| Capacidad / lente | Definición en el libro (cita literal) | GCI 2024 | NCSI | Penaliza |
|---|---|---|---|---|
| **Robustecimiento** (cap. 4) | «Capacidad de resistir perturbaciones externas sin colapsar, fortaleciendo las estructuras internas (tecnológicas, humanas) para soportar impactos iniciales» | LS1 derecho penal sobre ciberdelito, LS2 regulación, TS3 marco de estándares, OS1 estrategia nacional, OS2 agencia responsable | 1 política, 6 habilitadores digitales, 8 datos personales, 11 ciberdelito | P_amenazas |
| **Adaptabilidad** (cap. 4) | «Capacidad de ajustar dinámicamente las respuestas internas frente a cambios en el entorno, permitiendo flexibilidad y evolución» | TS1 CSIRT nacional, CS2 mecanismos internacionales, CS4 alianzas público-privadas, CS5 cooperación interagencial | 7 análisis de amenazas, 9 respuesta a incidentes | — |
| **Conservación** (cap. 4) | «Capacidad de mantener funciones esenciales y estructuras críticas frente a perturbaciones, asegurando continuidad operativa» | TS2 CSIRT sectoriales, LS2 regulación (incluye infraestructura crítica según el informe ITU) | 5 infraestructura crítica, 10 gestión de crisis | P_plataforma |
| **Antifragilidad** (cap. 4) | «aquella capacidad de mejorar y fortalecerse ante el estrés, la incertidumbre y los cisnes negros» | CDS1–CDS6 (concienciación, formación, academia, I+D, industria, incentivos), OS3 métricas, CS1 bilaterales, CS3 multilaterales | 2 contribución global, 3 educación, 4 I+D | — |
| **Carbono** (Sobre este libro; Conclusiones) | «El carbono hace mención a lo humano, a lo vivo, a lo sintiente, a lo reflexivo» | CDS1–CDS6, CS1–CS5 | 2, 3, 4 | — |
| **Silicio** (ídem) | «el Silicio hace mención a la tecnología, a lo digital, a lo artificial» | TS1–TS3 | 5, 6, 9 | — |

Sin asignar: NCSI 12 (ciberdefensa militar); sigue contando en el NCSI total del KCRCI.
Fundamentos tomados del libro (paráfrasis): la robustez se asocia a formalizar estructuras (funciones, roles, políticas) y
otorga rigidez; la adaptabilidad se basa en la retroalimentación (Gershenson) y en planes que se actualizan tras
incidentes; la conservación se relaciona con activos críticos y continuidad (ISO 22301, BIA, RTO) y es “la base del
modelo”; la antifragilidad, en aprender de cada incidente para mejorar. El equilibrio adaptación − robustez se inspira en
la frase del cap. 4: los sistemas adaptativos complejos se mueven entre la robustez y la adaptación, «y al equilibrio entre
estos se le conoce como criticalidad». La lente carbono/silicio sigue la conclusión del libro de «desplazar el foco
tradicionalmente centrado en la tecnología (el silicio) hacia una visión que privilegie lo humano (el carbono)». Todas las
citas fueron verificadas literalmente contra `docs/` del repositorio del libro.

## Datos y verificación

| Archivo | Contenido | Origen |
|---|---|---|
| `data/ncsi.json` | rank, puntaje NCSI y DDL de 162 países | https://ncsi.ega.ee/ncsi-index/ |
| `data/ncsi_detail.json` | 12 indicadores (puntos/máx.) por país | fichas https://ncsi.ega.ee/country/<iso2>/ |
| `data/gci2024.json` | GCI 2024: total, nivel, 5 pilares y 19 subindicadores de 194 países | Banco Mundial Data360, dataset `ITU_GCI` (datos de ITU, CC BY-NC-SA 3.0 IGO) |
| `data/gci2024_profiles.json` | transcripción manual de 75 perfiles del PDF del informe | verificación cruzada |
| `data/capabilities.json` | asignación de indicadores a capacidades y lentes | propuesta del atlas |
| `data/rankings.json` | unión por ISO3 que lee la página | generado por el script |
| `data/kev.json`, `data/cloudflare-*.json` | instantáneas de los feeds | CISA, cloudflarestatus.com |
| `data/countries.geojson`, `data/small-states.json` | fronteras 1:110m y puntos de Estados pequeños | Natural Earth v5.1.2 |
| `data/iso3166.json` | ISO 3166 alfa-2/alfa-3 | lukes/ISO-3166-Countries-with-Regional-Codes |

Verificaciones realizadas (9-dic-2026):
- **NCSI (162/162):** el puntaje y el rank de cada ficha de país coinciden con la tabla del ranking, y la suma de puntos de
  los 12 indicadores / 120 reproduce el puntaje en todos los casos.
- **GCI, Data360 vs. informe:** en los 194 países la suma de los 5 pilares = total (±0,05), y el nivel calculado
  coincide con la lista de niveles del informe (pp. 24–25) en los 194.
- **GCI, Data360 vs. perfiles PDF (75 transcritos: 60 + 15 al azar):** 54 idénticos; 20 difieren solo en *desarrollo de
  capacidades* por ≤ 0,16 puntos; **Alemania**: el perfil PDF da cooperación 15,99 (total 93,84, incompatible con su nivel
  T1); Data360 da 20 (97,85, compatible) → se usa Data360. **El Salvador**: el informe imprimió por error el perfil de
  Sierra Leona; el perfil corregido de ITU (`CountryProfiles/SLV.SVG`) coincide con Data360. Cada diferencia se muestra en
  el panel del país.
- El atlas usa Data360 como fuente GCI. ITU publica niveles, no ranking, y no respalda rankings alternativos.

## Feeds en línea y CORS (probado 2026-12-09)

| Feed | CORS | Uso |
|---|---|---|
| `www.cisa.gov/.../known_exploited_vulnerabilities.json` | **no** | no se intenta por defecto (evita error de consola); `?kev=directo` lo prueba |
| `cdn.jsdelivr.net/gh/cisagov/kev-data@main/...` (espejo del repo oficial de CISA) | `*` | fuente en línea (caché ≤ 12 h) |
| `raw.githubusercontent.com/cisagov/kev-data/...` | `*` | **no se usa**: desde `*.github.io` el navegador reutiliza la conexión HTTP/2 de GitHub Pages y recibe un 404 |
| `www.cloudflarestatus.com/api/v2/summary.json`, `incidents.json` | `*` | en línea |
| `data/*.json` | mismo origen | respaldo; la página indica qué fuente usó |

## Pruebas (QA) realizadas

Chrome headless (Playwright) en escritorio 1440×900 y móvil (Pixel 7): globo 3D, `?modo=2d`, navegador sin WebGL
(cae a 2D), selector de país, clic en país (3D y 2D), cambio de las 9 capas, orden de la tabla por columna, teclado
(Enter en fila), enlace profundo `#ISO3`, fallo simulado de feeds (usa instantáneas), 0 errores de consola, 0 violaciones
CSP, sin desbordamiento horizontal en móvil, html-validate sin errores. CSP por meta: `style-src 'unsafe-inline'` es
necesario porque globe.gl inyecta estilos en tiempo de ejecución (probado: sin él hay 6 violaciones); scripts solo `'self'`.

## Actualizar datos

### Automático (GitHub Actions)
`.github/workflows/update-data.yml`, diario a las **09:00 UTC (06:00 hora de Chile, UTC-3)** y manual desde la pestaña
*Actions → Actualizar datos del Atlas → Run workflow* (opción `fast` o `weekly`).
- **Diario (lun–sáb):** CISA KEV y Cloudflare Status (`--only kev`, `--only cloudflare`).
- **Semanal (domingo):** además ranking NCSI, fichas NCSI (12 indicadores, ~7 min) y GCI 2024, y regenera `rankings.json`.
- **Validaciones:** cada fuente se rechaza (y se conserva el archivo anterior) si está vacía o rota, si tiene menos del 90 %
  de registros que el archivo previo (Cloudflare: 70 %), si KEV tiene menos de 1000 entradas o si el GCI tiene más de 5
  países cuya suma de pilares no coincide con el total. Después se comprueba que todos los `data/*.json` sean JSON válido.
  Las fuentes rechazadas generan una **advertencia** en la ejecución (se ve en *Actions*) pero no la hacen fallar; lo que sí se descargó bien se guarda. Con la opción manual `strict` la ejecución sí falla.
- **Commit solo si cambió el contenido:** los sellos de tiempo (`retrieved`, `snapshotRetrieved`, `generated`) no cuentan como
  cambio, En los archivos de Cloudflare también se ignoran los `updated_at` de la página y de los componentes, que cambian aunque ningún estado cambie; los cambios de estado sí cuentan. Así que un día sin novedades no genera commit. Por eso el sello indica cuándo cambió la fuente por última vez.
- **Pages:** los commits hechos con el `GITHUB_TOKEN` no disparan la construcción de GitHub Pages, así que el workflow
  solicita la reconstrucción con `POST /repos/{owner}/{repo}/pages/builds` (permiso `pages: write`).
- Permisos: `contents: write` y `pages: write`; acciones fijadas por SHA; grupo de concurrencia `update-atlas-data`; tiempo máximo 30 min.

### Manual
```bash
python3 scripts/update_atlas_data.py                    # NCSI ranking + GCI (Data360) + KEV + Cloudflare + rankings.json
python3 scripts/update_atlas_data.py --only ncsi-detail # 12 indicadores NCSI por país (~7 min, 162 descargas)
python3 scripts/update_atlas_data.py --only kev         # o ncsi | gci | cloudflare | merge
python3 scripts/update_atlas_data.py --fail-on-reject   # sale con código 1 si alguna fuente fue rechazada
git add data && git commit -m "Actualiza datos del atlas" && git push
```
Solo biblioteca estándar de Python; sin credenciales. Para cambiar la asignación de capacidades edita
`data/capabilities.json` (no requiere tocar código).

### Conectar más feeds
1. Agrega la fuente a `FEEDS` en `assets/app.js` (`[{url,label,live:true}, {url:'data/x.json',label:'instantánea',live:false}]`; `firstOk` usa la primera que responde).
2. Añade el host a `connect-src` de la CSP en `index.html`. Debe enviar CORS; si no, usa solo instantánea.
3. Escribe su función de señales y súmala en `compute()` (o asígnala como `penalty` de una capacidad); documenta el peso aquí.
4. Agrega la descarga de la instantánea al script.

Candidatos: EPSS (`api.first.org/data/v1/epss`), estados de AWS/Azure/GCP. Cloudflare Radar requiere token: no ponerlo en el cliente.

## Limitaciones
- Indicadores nacionales de compromiso y capacidad formal; no miden la cultura ni la madurez real de organizaciones.
- La asignación a capacidades es una propuesta; varias capacidades dependen de pocos subindicadores (p. ej. Conservación en GCI: 2).
- Los subindicadores GCI de Data360 están normalizados 0–1 y pueden tener redondeos distintos a los perfiles PDF.
- NCSI se actualiza de forma continua (cada ficha muestra su versión); GCI 2024 es una foto 2023–2024.
- Las penalizaciones dependen del momento de consulta; KEV vía jsDelivr puede ir hasta ~12 h atrasado.

## Licencias
Código: MIT. Textos: CC BY-NC-SA 4.0. Datos: según cada fuente (NCSI © e-Governance Academy; GCI © ITU, CC BY-NC-SA 3.0 IGO
vía Banco Mundial; KEV y Cloudflare Status, información pública). globe.gl © Vasco Asturiano (MIT).
