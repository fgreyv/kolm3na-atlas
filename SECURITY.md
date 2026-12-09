# Política de seguridad · Atlas K de Complejidad Cibernética

## Reportar una vulnerabilidad
Usa **Security → Report a vulnerability** en este repositorio (reporte privado de vulnerabilidades de GitHub).
No abras un issue público con detalles explotables. Indica el archivo o URL afectada, cómo reproducirlo y el impacto.

## Alcance
- Sitio estático en GitHub Pages (https://fgreyv.github.io/kolm3na-atlas/): HTML/CSS/JS sin backend, sin cookies,
  sin almacenamiento local y sin secretos.
- Datos: `data/*.json` actualizados por `scripts/update_atlas_data.py` y por el workflow `.github/workflows/update-data.yml`.
- globe.gl 2.46.2 está dentro del repositorio (`vendor/`), sin CDN de scripts.

## Controles aplicados
- **CSP por meta**: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;
  connect-src 'self' https://www.cisa.gov https://cdn.jsdelivr.net https://www.cloudflarestatus.com; object-src 'none';
  base-uri 'self'; form-action 'none'`. `style-src 'unsafe-inline'` es necesario porque globe.gl inyecta estilos en
  tiempo de ejecución. GitHub Pages no permite cabeceras HTTP propias; por eso no hay `frame-ancestors` (no expresable por meta).
- **Referrer-Policy** `strict-origin-when-cross-origin` por meta. HTTPS obligatorio en Pages.
- Los datos externos (KEV, Cloudflare) se insertan en el DOM escapados (`esc()`), no como HTML sin filtrar.
- **Workflow**: `permissions: {}` a nivel global y `contents: write` + `pages: write` solo en el job; acciones fijadas por
  SHA completo; entradas pasadas por variables de entorno (sin interpolación en el shell); timeout y concurrencia.
- **Actions del repositorio**: solo acciones de GitHub; SHA pinning obligatorio; token por defecto de solo lectura;
  Actions no puede aprobar PRs; los workflows de forks de colaboradores externos requieren aprobación.
- **Rama `main`**: ruleset que bloquea force-push y borrado. Etiquetas `v*`: bloqueadas borrado/reescritura.
- **Cadena de suministro**: Dependabot alerts y security updates; Dependabot para `github-actions`; CodeQL (actions,
  JavaScript, Python); secret scanning y push protection.
