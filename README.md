# Atlas K de Complejidad Cibernética (KCRCI)

**Índice K de Resiliencia Cibernética Compleja (KCRCI) y capacidades ciber resilientes · Laboratorio 0rnitorrinco AI**
*K Index of Complex Cyber Resilience (KCRCI) and cyber-resilient capacities · 0rnitorrinco AI Lab*

Globo interactivo del Índice K y de las **cuatro capacidades ciber resilientes del modelo Kolm3na** (robustecimiento,
adaptabilidad, conservación, antifragilidad), con la mirada **Más Carbono, Menos Silicio**, derivado del libro
[*Más Carbono, Menos Silicio – Cuaderno uno*](https://fgreyv.github.io/mas-carbono-menos-silicio/).

**Sitio:** https://fgreyv.github.io/kolm3na-atlas/ · parámetros: `?capa=rob|ada|con|ant|carbono|silicio|balance|criticalidad|eci|exposicion`, `?econ=1` (abre la sección económica),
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

## Capa «Complejidad Económica + Amenazas por Rubro» (exploratoria)

Capa complementaria que **no modifica el KCRCI ni las capacidades**. Al seleccionar un país, el panel muestra una sección
plegable con su ECI (y puesto en el ranking oficial de Harvard), sus 10 principales productos exportados (peso, PCI y presión
de amenazas del rubro) como mapa de árbol y tabla, un índice de **exposición sectorial** y una lectura Kolm3na breve generada
solo con los datos. El globo y la tabla suman dos capas/columnas: `eci` y `exposicion`.

**Lectura Kolm3na (interpretación del atlas, no del libro):** complejidad económica ≈ variedad de capacidades productivas
(saber hacer humano acumulado, *carbono*); dependencia de rubros muy atacados ≈ mayor exposición de *silicio*.

| Archivo | Contenido | Origen |
|---|---|---|
| `data/economic-complexity.json` | ISO3 → ECI, rank, exportaciones, top 10 productos (HS92 4 dígitos + servicios: código, nombre, rubro, peso, PCI), participación por rubro, HHI | Harvard Growth Lab, Atlas of Economic Complexity — API GraphQL pública (`/api/graphql` y `/api/countries/graphql`), año 2024 |
| `data/sector-threat-pressure.json` | rubro → presión 0–1, valores por fuente, cruce rubro → industria y criterio | IBM X-Force 2026, Verizon DBIR 2026 (Tabla 3), ransomware.live 2025 |

**Fórmulas**
```
Peso(producto)       = exportación del producto / exportación total del país (bienes + servicios informados), año 2024
p_f(i)               = valor_f(i) / máx_j valor_f(j)          por fuente f e industria i (0–1)
Presión(rubro)       = promedio de p_f del cruce rubro → industria (solo fuentes que publican esa industria; si ninguna: null = «sin dato»)
Exposición sectorial = 100 · Σ peso_rubro · Presión(rubro) / Σ peso_rubro con dato      cobertura = Σ peso_rubro con dato (< 75 % → «*»)
```
Rubros: los 10 sectores de bienes de Harvard (el capítulo HS 71 —oro, plata, diamantes, joyería— se separa como «2p» porque
mezcla minería y manufactura) y las 5 categorías de servicios. «Otros» y «servicios no especificados» quedan sin dato.
ECI: solo países del ranking oficial de complejidad (145); el resto muestra «fuera del ranking oficial». Secundaria: OEC
(oec.world) sirve para contrastar manualmente; no se usa en el JSON.

**Actualizar**
```bash
python3 scripts/update_economic_complexity.py            # último año publicado por Harvard (~6 min, 1 consulta por país)
python3 scripts/update_economic_complexity.py --year 2024 --countries CHL,ARG   # prueba rápida
python3 scripts/build_sector_pressure.py                 # tras editar SOURCES/CROSSWALK con la nueva edición de cada informe
git add data scripts && git commit -m "Actualiza capa de complejidad económica" && git push
```
Para la presión por rubro, cuando salga una nueva edición (IBM ~feb., DBIR ~abr.–may., ransomware.live anual) transcribe
los valores en `SOURCES` de `scripts/build_sector_pressure.py`, cita URL y período, y vuelve a generar. Harvard publica
datos una vez al año, así que no hace falta un refresco diario. Si se quiere automatizar, se podría añadir al paso
semanal del workflow (`.github/workflows/update-data.yml`) un `python3 scripts/update_economic_complexity.py` con la misma
validación de «no sobrescribir si viene incompleto» (el script ya sale con error si obtiene menos de la mitad de los países);
no se hizo para no tocar el workflow.

**Limitaciones:** exportaciones ≠ huella digital; las estadísticas sectoriales son globales y arrastran el sesgo de cada
fuente (clientes de IBM, contribuyentes de Verizon, reclamos de grupos de ransomware), no la situación de cada país;
la mayoría de los bienes cae en «manufactura» y comparte presión; el cruce Harvard → industria es aproximado; correlación
no implica causalidad. ENISA Threat Landscape 2025 se cita como contexto pero no entra al cálculo (solo UE y dominado por
DDoS contra administración pública). Datos de Harvard: CC0 1.0 en Harvard Dataverse (doi:10.7910/DVN/T4CHWJ), con cita solicitada: *Growth Lab at Harvard University. The Atlas of Economic Complexity. https://atlas.hks.harvard.edu*.

## Comparador (2–5 países)

- Sección **Compare / Comparar** (`#comparar`): de 2 a 5 países, con mensajes al intentar bajar de 2 o pasar de 5.
- **Radar SVG propio** (sin librerías) con los ejes Robustecimiento, Adaptabilidad, Conservación, Antifragilidad, Carbono y Silicio (0–100). Cada país tiene color y trazo distintos; un eje **sin dato no se dibuja como 0**: no hay vértice en ese eje, solo se unen ejes contiguos con valor y la leyenda lo indica.
- **Tabla comparativa** con KCRCI, NCSI (+rank), GCI 2024 (+nivel), las 6 dimensiones, balances, ECI y exposición sectorial: los mismos valores que calcula el Atlas, sin estimar faltantes.
- **Exportar:** PNG del radar (1040×940, generado en el navegador desde el SVG) y CSV de la tabla (UTF-8 con BOM, mismos encabezados y textos que la tabla).
- **Enlace compartible:** `#comparar=CHL,URY,BRA` (también `#compare=`). Sin enlace, compara el país de mayor KCRCI del mundo con el de mayor KCRCI de América del Sur.

## Playbook de capacidades (`data/playbook.json`)

- **Regla de activación:** una capacidad (Robustecimiento, Adaptabilidad, Conservación, Antifragilidad, Carbono, Silicio) activa el playbook si es **< 70** o **< media de su nivel GCI 2024** (sin nivel: solo el umbral). Sin dato: no se activa.
- **Contenido por capacidad (ES/EN):**
  - qué significa un valor bajo en el Atlas;
  - indicadores clave: los subindicadores GCI y categorías NCSI asignados en `data/capabilities.json`, con los valores del país;
  - **3 recomendaciones** de buena práctica general derivadas de las definiciones de los indicadores [NCSI](https://ncsi.ega.ee/indicators/) y GCI 2024, cada una con sus códigos (p. ej. `NCSI 9.2`, `GCI TS1`), **sin estadísticas**.
- **Países de referencia calculados en el navegador:** los 3 con valor mayor (no parcial) en la misma capacidad, dentro del mismo nivel GCI y dentro del mismo continente. No se escriben a mano.
- Se muestra en la ficha del país (desplegable «Capacity playbook») y en el comparador (fila «Playbook (triggered)» y una ficha por país).
- `python3 scripts/check_playbook.py` valida la estructura y que cada referencia pertenezca a la capacidad.
- Es orientación general, no asesoría.

## Para organizaciones / For organizations

- Página imprimible **`organizaciones.html`** (EN por defecto, selector EN | ES con la misma preferencia `k3-lang` y `?lang=`), enlazada desde el menú del Atlas. Botón «Imprimir / guardar PDF»; con CSS de impresión: fondo blanco, sin menús, tablas sin cortes, lista de autoevaluación en página nueva (A4 o Carta).
- Markdown: [`docs/organizaciones.md`](docs/organizaciones.md) (ES) y [`docs/organizations.md`](docs/organizations.md) (EN).
- Contenido: del índice país a la organización; las **cuatro capacidades** y las **siete fases** del modelo Kolm3na con nombres, énfasis y objetivos **citados literalmente** del capítulo 4 (ES `docs/`, EN `docs/en/` del libro); lista de autoevaluación por fase y por capacidad (Sí / Parcial / No / Notas). Es una herramienta de reflexión, no una certificación.
- Se genera con `python3 scripts/build_org_guide.py --book <clon de fgreyv/mas-carbono-menos-silicio>`; con `--book` el script verifica que cada cita exista en el libro y falla si alguna no coincide. Las definiciones de capacidades salen de `data/capabilities.json`.

## Idiomas / Languages (EN | ES)

- **Inglés por defecto.** Selector **EN | ES** en la cabecera (botones con `aria-pressed`). La preferencia se guarda en `localStorage['k3-lang']`; `?lang=en` o `?lang=es` la sobrescribe para esa visita (no se guarda hasta pulsar el selector). Al cambiar se actualizan `<html lang>`, `<title>` y la meta descripción.
- **Textos estáticos:** `assets/i18n.js` (`window.K3_STR.en` / `.es`), aplicados con `data-i18n` (texto), `data-i18n-html` (HTML de confianza) y `data-i18n-attr="atributo:clave"`. La metodología usa bloques paralelos `<div data-l="en">` / `<div data-l="es" hidden>`; tablas y elementos con `id` se comparten.
- **Textos dinámicos:** `L2('es', 'en')` en `assets/app.js`; nombres de países (`name_en` en `data/rankings.json`), capacidades (`name_en`, `book_ref_en`, `book_quote_en`, `rationale_en`, `gci_labels_en`, `ncsi_labels_en` en `data/capabilities.json`), productos y rubros (`name_en` de Harvard) y fuentes por rubro (`*_en` en `data/sector-threat-pressure.json`, generado por `scripts/build_sector_pressure.py`).
- **Citas del libro en inglés:** redacción literal de la edición inglesa (`docs/en` de [fgreyv/mas-carbono-menos-silicio](https://fgreyv.github.io/mas-carbono-menos-silicio/en/)). Los nombres NCSI en inglés son los oficiales de e-Governance Academy; las etiquetas GCI en inglés son traducciones del atlas.
- **Números:** se mantiene el punto decimal en ambos idiomas (mismos valores; solo cambian los textos). Las notas de verificación por país están solo en español (el panel lo indica en inglés).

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
vía Banco Mundial; KEV y Cloudflare Status, información pública; Atlas of Economic Complexity (Harvard Growth Lab;
datos CC0 1.0, cita solicitada); cifras sectoriales citadas de IBM, Verizon y ransomware.live). globe.gl © Vasco Asturiano (MIT).
