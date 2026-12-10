#!/usr/bin/env python3
"""Genera la guía «Para organizaciones / For organizations» del Atlas K.

Salidas: docs/organizaciones.md (ES), docs/organizations.md (EN) y organizaciones.html (bilingüe, EN por defecto, imprimible).
Las definiciones de capacidades salen de data/capabilities.json (book_quote / book_quote_en). Las citas de fases son literales
del capítulo 4 del libro; con --book RUTA se verifica que cada cita exista en docs/04-modelo-kolm3na.md y docs/en/04-kolm3na-model.md.

Uso: python3 scripts/build_org_guide.py [--book ../mas-carbono-menos-silicio]
"""
import argparse, html, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BOOK_ES = "https://fgreyv.github.io/mas-carbono-menos-silicio/04-modelo-kolm3na/"
BOOK_EN = "https://fgreyv.github.io/mas-carbono-menos-silicio/en/04-kolm3na-model/"
ATLAS = "https://fgreyv.github.io/kolm3na-atlas/"

# Fases: nombre, énfasis (lista «Estructura en siete fases progresivas») y primera frase del objetivo específico, literales del libro.
PHASES = [
    {"n": 1, "es": "Entendimiento del Negocio", "en": "Understanding the Business",
     "emph_es": "CMMI 1, robustecimiento inicial", "emph_en": "CMMI 1, initial robustening",
     "obj_es": "Identificar los activos críticos y el propósito organizacional alcanzando una cobertura mínima del 90% de los elementos esenciales que sustentan la operación y la misión de la organización.",
     "obj_en": "Identify the critical assets and the organizational purpose, reaching a minimum coverage of 90% of the essential elements that sustain the operation and the mission of the organization.",
     "check": [("Los activos críticos (hardware, software, datos sensibles) están inventariados; el libro plantea una cobertura mínima del 90 %.", "Critical assets (hardware, software, sensitive data) are inventoried; the book sets a minimum coverage of 90%."),
               ("El propósito organizacional está explícito y compartido (ejemplo del libro: «garantizar continuidad y confianza»).", "The organizational purpose is explicit and shared (book example: “to guarantee continuity and trust”)."),
               ("La cadena de valor y los procesos críticos que se protegerán están delimitados.", "The value chain and the critical processes to be protected are delimited.")]},
    {"n": 2, "es": "Análisis Dinámico del Riesgo", "en": "Dynamic Risk Analysis",
     "emph_es": "CMMI 2, robustecimiento y adaptabilidad", "emph_en": "CMMI 2, robustening and adaptability",
     "obj_es": "Cuantificar los riesgos inherentes y residuales asociados a los activos críticos identificados en la Fase 1, alcanzando una cobertura mínima del 90% de los riesgos identificados y un número de riesgos únicos (Nu) superior a 25.",
     "obj_en": "Quantify the inherent and residual risks associated with the critical assets identified in Phase 1, reaching a minimum coverage of 90% of the identified risks and a number of unique risks (Nu) greater than 25.",
     "check": [("Los riesgos inherentes y residuales de los activos críticos están cuantificados (meta del libro: 90 % de cobertura y más de 25 riesgos únicos).", "Inherent and residual risks of the critical assets are quantified (book target: 90% coverage and more than 25 unique risks)."),
               ("Amenazas y vulnerabilidades se referencian a catálogos (MITRE ATT&CK, OWASP Top 10) con impacto financiero y probabilidad.", "Threats and vulnerabilities are referenced to catalogues (MITRE ATT&CK, OWASP Top 10) with financial impact and probability."),
               ("La incertidumbre y las dependencias se modelan con simulación (método de Monte Carlo).", "Uncertainty and dependencies are modelled with simulation (Monte Carlo method).")]},
    {"n": 3, "es": "Definición del Ambiente de Control y Estructura de Gobierno", "en": "Definition of the Control Environment and Governance Structure",
     "emph_es": "CMMI 3, conservación estructural", "emph_en": "CMMI 3, structural conservation",
     "obj_es": "Diseñar y establecer un ambiente de control estructurado y una estructura de gobierno que sirvan como base para la gestión de riesgos identificados en la Fase 2, alcanzando un número mínimo de 10 KPIs definidos con una alineación normativa y operativa superior al 95%.",
     "obj_en": "Design and establish a structured control environment and a governance structure that serve as the base for the management of the risks identified in Phase 2, reaching a minimum number of 10 defined KPIs with a normative and operational alignment greater than 95%.",
     "check": [("Políticas, roles, responsabilidades, métricas y monitoreo están definidos y alineados con estándares internacionales.", "Policies, roles, responsibilities, metrics and monitoring are defined and aligned with international standards."),
               ("Hay al menos 10 KPIs definidos, con alineación normativa y operativa superior al 95 %.", "There are at least 10 defined KPIs, with normative and operational alignment above 95%.")]},
    {"n": 4, "es": "Implementación de Controles Higiénicos", "en": "Implementation of Hygienic Controls",
     "emph_es": "CMMI 3, robustecimiento práctico", "emph_en": "CMMI 3, practical robustening",
     "obj_es": "Implementar controles higiénicos básicos esenciales para mitigar riesgos comunes identificados en la Fase 2 (meta: reducir vulnerabilidades críticas en un 80%), estableciendo una postura mínima de seguridad que proteja la cadena de valor y el propósito organizacional definidos en la Fase 1, con una disponibilidad operativa superior al 95% frente a amenazas básicas",
     "obj_en": "Implement basic hygienic controls essential for mitigating common risks identified in Phase 2 (goal: reduce critical vulnerabilities by 80%), establishing a minimum security posture that protects the value chain and the organizational purpose defined in Phase 1, with an operational availability greater than 95% in the face of basic threats",
     "check": [("Los controles higiénicos básicos frente a riesgos comunes están implementados (meta del libro: reducir vulnerabilidades críticas en un 80 %).", "Basic hygienic controls against common risks are implemented (book target: reduce critical vulnerabilities by 80%)."),
               ("La disponibilidad operativa frente a amenazas básicas supera el 95 %.", "Operational availability against basic threats is above 95%.")]},
    {"n": 5, "es": "Implementación de Controles Basales-Medios", "en": "Implementation of Baseline-Intermediate Controls",
     "emph_es": "CMMI 4, adaptabilidad y conservación", "emph_en": "CMMI 4, adaptability and conservation",
     "obj_es": "Implementar controles basales-medios para mitigar riesgos moderados identificados en la Fase 2 (meta: reducir riesgos residuales en un 70%), asumiendo una cobertura de controles higiénicos de la Fase 4 superior al 95%.",
     "obj_en": "Implement baseline-intermediate controls in order to mitigate moderate risks identified in Phase 2 (goal: reduce residual risks by 70%), assuming a coverage of hygienic controls from Phase 4 greater than 95%.",
     "check": [("La cobertura de controles higiénicos (Fase 4) supera el 95 % antes de avanzar.", "Coverage of hygienic controls (Phase 4) is above 95% before moving on."),
               ("Los controles basales-medios cubren seguridad de la información, continuidad del negocio y gestión de incidentes (metas del libro: −70 % de riesgo residual, RTO menor a 6 horas, disponibilidad superior al 97 % bajo ataques moderados).", "Baseline-intermediate controls cover information security, business continuity and incident management (book targets: −70% residual risk, RTO below 6 hours, availability above 97% under moderate attacks).")]},
    {"n": 6, "es": "Implementación de Controles Avanzados-Ciber Resilientes", "en": "Implementation of Advanced Cyber-Resilient Controls",
     "emph_es": "CMMI 5, antifragilidad técnica", "emph_en": "CMMI 5, technical antifragility",
     "obj_es": "Implementar controles avanzados y resilientes para mitigar amenazas complejas identificadas en la Fase 2 (meta: reducir riesgos residuales en un 90%), asumiendo una cobertura de controles basales-medios de la Fase 5 superior al 95%.",
     "obj_en": "Implement advanced and resilient controls in order to mitigate complex threats identified in Phase 2 (goal: reduce residual risks by 90%), assuming a coverage of baseline-intermediate controls from Phase 5 greater than 95%.",
     "check": [("La cobertura de controles basales-medios (Fase 5) supera el 95 %.", "Coverage of baseline-intermediate controls (Phase 5) is above 95%."),
               ("Los controles avanzados abordan amenazas sofisticadas (p. ej., ransomware) con proactividad y reactividad (metas del libro: −90 % de riesgo residual, RTO menor a 4 horas, disponibilidad superior al 99 %).", "Advanced controls address sophisticated threats (e.g. ransomware) with proactivity and reactivity (book targets: −90% residual risk, RTO below 4 hours, availability above 99%).")]},
    {"n": 7, "es": "Transformando la Cultura de Ciberseguridad", "en": "Transforming the Cybersecurity Culture",
     "emph_es": "CMMI 5, antifragilidad cultural", "emph_en": "CMMI 5, cultural antifragility",
     "obj_es": "Desarrollar una cultura de ciberseguridad sostenible que trascienda de lo individual a lo organizacional en un plazo de 90 días hábiles, alcanzando un nivel donde el 90% de los empleados reporten incidentes y el 95% de los procesos sean resilientes, asumiendo una cobertura de controles avanzados de la Fase 6 superior al 95%.",
     "obj_en": "Develop a sustainable cybersecurity culture that transcends from the individual to the organizational within a period of 90 business days, reaching a level where 90% of employees report incidents and 95% of processes are resilient, assuming a coverage of advanced controls from Phase 6 greater than 95%.",
     "check": [("Al menos el 90 % de las personas reporta incidentes y el 95 % de los procesos es resiliente (metas del libro).", "At least 90% of people report incidents and 95% of processes are resilient (book targets)."),
               ("La conciencia, la capacitación y la comunicación sobre amenazas son continuas, no campañas aisladas.", "Awareness, training and communication about threats are continuous, not isolated campaigns.")]},
]
# Capacidades → fases donde el libro las enfatiza (lista «Estructura en siete fases progresivas»).
CAP_PHASES = {"rob": [1, 2, 4], "ada": [2, 5], "con": [3, 5], "ant": [6, 7]}
CAP_CHECK = {
    "rob": [("Las defensas soportan ataques básicos y conocidos sin colapsar (parches al día, autenticación robusta).", "Defences withstand basic, known attacks without collapsing (up-to-date patches, strong authentication).")],
    "ada": [("Las respuestas se ajustan cuando cambia el entorno: detección, respuesta a incidentes y lecciones aprendidas que modifican procesos.", "Responses adjust when the environment changes: detection, incident response and lessons learned that change processes.")],
    "con": [("Las funciones esenciales se mantienen ante perturbaciones: continuidad del negocio y respaldos probados.", "Essential functions are maintained under disruption: business continuity and tested backups.")],
    "ant": [("Tras un incidente o un ejercicio, la organización cambia controles y sale fortalecida, no solo se recupera.", "After an incident or an exercise, the organization changes controls and comes out stronger, not just recovered.")],
}
ATLAS_HINT = {
    "rob": ("Un Robustecimiento país bajo sugiere un marco legal y estratégico menos completo: la organización depende más de sus propias políticas y controles básicos.", "A low country Robustening suggests a less complete legal and strategic framework: the organization relies more on its own policies and basic controls."),
    "ada": ("Una Adaptabilidad país baja sugiere menor apoyo de CSIRT y análisis de amenazas nacionales: conviene fortalecer la detección y respuesta propias y las redes sectoriales.", "A low country Adaptability suggests less support from national CSIRTs and threat analysis: it is worth strengthening in-house detection and response and sector networks."),
    "con": ("Una Conservación país baja sugiere menos estructura nacional de infraestructura crítica y crisis: la continuidad propia pesa más.", "A low country Conservation suggests less national critical-infrastructure and crisis structure: the organization's own continuity weighs more."),
    "ant": ("Una Antifragilidad país baja sugiere menos formación, investigación y cooperación disponibles: el aprendizaje interno y la cultura son aún más importantes.", "A low country Antifragility suggests less education, research and cooperation available: internal learning and culture matter even more."),
}
SOUL = ("interconecta las dimensiones personales (individuos), organizacionales (procesos, estructuras) y estatales (marcos normativos, entorno global)",
        "interconnects the personal (individuals), organizational (processes, structures), and state (regulatory frameworks, global environment) dimensions")

T = {
    "title": ("Para organizaciones: del Atlas K al modelo Kolm3na", "For organizations: from the K Atlas to the Kolm3na model"),
    "lead": ("El Atlas K mide el entorno nacional: compromisos y capacidades de cada Estado según NCSI e ITU GCI 2024. El modelo Kolm3na se aplica dentro de la organización. Esta guía conecta ambas miradas y propone una lista de autoevaluación para reflexionar en equipo.",
             "The K Atlas measures the national environment: each state's commitments and capacities according to NCSI and ITU GCI 2024. The Kolm3na model is applied inside the organization. This guide connects both views and proposes a self-assessment list for team reflection."),
    "notice": ("Herramienta de reflexión, no una certificación ni una auditoría. Los puntajes del Atlas describen al país, no a tu organización.",
               "A reflection tool, not a certification or an audit. Atlas scores describe the country, not your organization."),
    "h_bridge": ("1. Del índice país a la organización", "1. From the country index to the organization"),
    "bridge": ("Según el libro, el modelo Kolm3na {q} (cap. 4, «Alma del modelo Kolm3na»). El Atlas aporta la dimensión estatal; la organización trabaja las dimensiones personal y organizacional a través de las siete fases.",
               "According to the book, the Kolm3na model {q} (ch. 4, “Soul of the Kolm3na model”). The Atlas provides the state dimension; the organization works on the personal and organizational dimensions through the seven phases."),
    "bridge_how": ("Busca tu país en el Atlas y mira sus cuatro capacidades. Una capacidad nacional baja no dice cómo está tu organización: indica dónde el entorno ofrece menos apoyo y, por lo tanto, dónde conviene que la organización sea más autosuficiente. Esta lectura es una interpretación del Atlas, no una afirmación del libro.",
                   "Look up your country in the Atlas and check its four capacities. A low national capacity does not say how your organization is doing: it shows where the environment offers less support and, therefore, where the organization should be more self-reliant. This reading is an interpretation of the Atlas, not a claim made by the book."),
    "th_cap": ("Capacidad", "Capacity"), "th_def": ("Definición en el libro (cita)", "Definition in the book (quote)"),
    "th_hint": ("Si el valor país es bajo…", "If the country value is low…"), "th_ph": ("Fases donde el libro la enfatiza", "Phases where the book emphasises it"),
    "h_phases": ("2. Las siete fases del modelo Kolm3na", "2. The seven phases of the Kolm3na model"),
    "phases_src": ("Nombres, énfasis y objetivos citados literalmente del capítulo 4 del libro.", "Names, emphasis and objectives quoted literally from chapter 4 of the book."),
    "phase": ("Fase", "Phase"), "emph": ("Énfasis según el libro", "Emphasis according to the book"), "obj": ("Objetivo específico", "Specific objective"),
    "h_check": ("3. Lista de autoevaluación", "3. Self-assessment checklist"),
    "check_how": ("Marca cada afirmación: Sí, Parcial o No. Las metas numéricas son las que propone el libro para cada fase; úsalas como referencia de conversación, no como umbral de aprobación.",
                  "Mark each statement: Yes, Partial or No. The numeric targets are those the book proposes for each phase; use them as a conversation reference, not as a pass mark."),
    "yes": ("Sí", "Yes"), "partial": ("Parcial", "Partial"), "no": ("No", "No"), "stmt": ("Afirmación", "Statement"), "notes": ("Notas", "Notes"),
    "h_capcheck": ("Por capacidad", "By capacity"), "h_phcheck": ("Por fase", "By phase"),
    "h_more": ("4. Para seguir", "4. Further reading"),
    "more": ("Capítulo 4 del libro «Más Carbono, Menos Silicio» (incluye la cuantificación del modelo: Rindex, Vorg y medición por fases) y el Atlas K para el contexto de tu país.",
             "Chapter 4 of the book “Más Carbono, Menos Silicio” (including the quantification of the model: Rindex, Vorg and measurement by phases) and the K Atlas for your country's context."),
    "book": ("Libro, capítulo 4", "Book, chapter 4"), "atlas": ("Atlas K", "K Atlas"), "print": ("Imprimir / guardar PDF", "Print / save as PDF"),
    "back": ("← Volver al Atlas", "← Back to the Atlas"), "org": ("Organización:", "Organization:"), "date": ("Fecha:", "Date:"), "who": ("Participantes:", "Participants:"),
    "foot": ("Kolm3na · Más Carbono, Menos Silicio · Freddy V. Grey · Laboratorio 0rnitorrinco AI", "Kolm3na · Más Carbono, Menos Silicio · Freddy V. Grey · 0rnitorrinco AI Lab"),
}

def L(k, lang): return T[k][0 if lang == "es" else 1]

def caps():
    c = json.loads((ROOT / "data/capabilities.json").read_text(encoding="utf-8"))
    return [d for d in c["capabilities"]]

def cap_name(d, lang): return d["name"] if lang == "es" else d["name_en"]
def cap_quote(d, lang): return d["book_quote"] if lang == "es" else d["book_quote_en"]
def cap_ref(d, lang): return d["book_ref"] if lang == "es" else d["book_ref_en"]
def ph_name(p, lang): return p["es"] if lang == "es" else p["en"]

def markdown(lang):
    i = 0 if lang == "es" else 1
    out = [f"# {L('title', lang)}", "", L("lead", lang), "", f"> **{L('notice', lang)}**", "",
           f"## {L('h_bridge', lang)}", "", L("bridge", lang).format(q="«" + SOUL[i] + "»" if lang == "es" else "“" + SOUL[i] + "”"), "", L("bridge_how", lang), "",
           f"| {L('th_cap', lang)} | {L('th_def', lang)} | {L('th_hint', lang)} | {L('th_ph', lang)} |", "|---|---|---|---|"]
    for d in caps():
        q = ("«" + cap_quote(d, lang) + "»") if lang == "es" else ("“" + cap_quote(d, lang) + "”")
        out.append(f"| **{cap_name(d, lang)}** | {q} ({cap_ref(d, lang)}) | {ATLAS_HINT[d['id']][i]} | {', '.join(str(n) for n in CAP_PHASES[d['id']])} |")
    out += ["", f"## {L('h_phases', lang)}", "", L("phases_src", lang), ""]
    for p in PHASES:
        o = p["obj_es"] if lang == "es" else p["obj_en"]
        out += [f"### {L('phase', lang)} {p['n']} - {ph_name(p, lang)}", "", f"- **{L('emph', lang)}:** {p['emph_es'] if lang == 'es' else p['emph_en']}",
                f"- **{L('obj', lang)}:** " + ("«" + o + "»" if lang == "es" else "“" + o + "”"), ""]
    out += [f"## {L('h_check', lang)}", "", L("check_how", lang), "", f"{L('org', lang)} ____________  {L('date', lang)} ____________  {L('who', lang)} ____________", "",
            f"### {L('h_phcheck', lang)}", ""]
    for p in PHASES:
        out += [f"**{L('phase', lang)} {p['n']} - {ph_name(p, lang)}**", ""] + [f"- [ ] {c[i]} — {L('yes', lang)} / {L('partial', lang)} / {L('no', lang)}" for c in p["check"]] + [""]
    out += [f"### {L('h_capcheck', lang)}", ""]
    for d in caps():
        out += [f"**{cap_name(d, lang)}**", ""] + [f"- [ ] {c[i]} — {L('yes', lang)} / {L('partial', lang)} / {L('no', lang)}" for c in CAP_CHECK[d["id"]]] + [""]
    out += [f"## {L('h_more', lang)}", "", L("more", lang), "", f"- {L('book', lang)}: {BOOK_ES if lang == 'es' else BOOK_EN}", f"- {L('atlas', lang)}: {ATLAS}",
            f"- {'Versión imprimible' if lang == 'es' else 'Printable version'}: {ATLAS}organizaciones.html{'?lang=es' if lang == 'es' else ''}", "",
            f"<sub>{'Generado por' if lang == 'es' else 'Generated by'} `scripts/build_org_guide.py`. {L('foot', lang)}</sub>", ""]
    return "\n".join(out)

def e(s): return html.escape(s, quote=True)

def html_block(lang):
    i = 0 if lang == "es" else 1
    q = lambda s: f"<q>{e(s)}</q>"
    h = [f'<div data-l="{lang}"' + (' lang="es" hidden' if lang == "es" else "") + ">",
         f'<h1>{e(L("title", lang))}</h1>', f'<p class="lead">{e(L("lead", lang))}</p>', f'<p class="notice"><strong>{e(L("notice", lang))}</strong></p>',
         f'<h2>{e(L("h_bridge", lang))}</h2>', "<p>" + e(L("bridge", lang)).replace("{q}", q(SOUL[i])) + "</p>", f'<p>{e(L("bridge_how", lang))}</p>',
         f'<table class="org-t"><caption class="sr">{e(L("h_bridge", lang))}</caption><thead><tr><th scope="col">{e(L("th_cap", lang))}</th><th scope="col">{e(L("th_def", lang))}</th><th scope="col">{e(L("th_hint", lang))}</th><th scope="col">{e(L("th_ph", lang))}</th></tr></thead><tbody>']
    for d in caps():
        h.append(f'<tr><th scope="row">{e(cap_name(d, lang))}</th><td>{q(cap_quote(d, lang))} <span class="ref">({e(cap_ref(d, lang))})</span></td><td>{e(ATLAS_HINT[d["id"]][i])}</td><td>{", ".join(str(n) for n in CAP_PHASES[d["id"]])}</td></tr>')
    h += ["</tbody></table>", f'<h2>{e(L("h_phases", lang))}</h2>', f'<p class="small">{e(L("phases_src", lang))}</p>', '<ol class="phases">']
    for p in PHASES:
        h.append(f'<li><h3>{e(L("phase", lang))} {p["n"]} - {e(ph_name(p, lang))}</h3><p><strong>{e(L("emph", lang))}:</strong> {e(p["emph_es"] if lang == "es" else p["emph_en"])}</p><p><strong>{e(L("obj", lang))}:</strong> {q(p["obj_es"] if lang == "es" else p["obj_en"])}</p></li>')
    h += ["</ol>", f'<h2 class="pb-before">{e(L("h_check", lang))}</h2>', f'<p>{e(L("check_how", lang))}</p>',
          f'<p class="fill">{e(L("org", lang))} <span class="line"></span> {e(L("date", lang))} <span class="line short"></span> {e(L("who", lang))} <span class="line"></span></p>']
    def table(title, rows):
        t = [f'<table class="check"><caption>{e(title)}</caption><thead><tr><th scope="col">{e(L("stmt", lang))}</th><th scope="col">{e(L("yes", lang))}</th><th scope="col">{e(L("partial", lang))}</th><th scope="col">{e(L("no", lang))}</th><th scope="col">{e(L("notes", lang))}</th></tr></thead><tbody>']
        t += [f'<tr><td>{e(r)}</td><td class="box" aria-label="{e(L("yes", lang))}">☐</td><td class="box" aria-label="{e(L("partial", lang))}">☐</td><td class="box" aria-label="{e(L("no", lang))}">☐</td><td class="notes"></td></tr>' for r in rows]
        return "".join(t) + "</tbody></table>"
    h.append(f'<h3>{e(L("h_phcheck", lang))}</h3>')
    for p in PHASES: h.append(table(f'{L("phase", lang)} {p["n"]} - {ph_name(p, lang)}', [c[i] for c in p["check"]]))
    h.append(f'<h3>{e(L("h_capcheck", lang))}</h3>')
    for d in caps(): h.append(table(cap_name(d, lang), [c[i] for c in CAP_CHECK[d["id"]]]))
    book = BOOK_ES if lang == "es" else BOOK_EN
    h += [f'<h2>{e(L("h_more", lang))}</h2>', f'<p>{e(L("more", lang))}</p>', f'<ul><li><a href="{book}">{e(L("book", lang))}</a></li><li><a href="./{"?lang=es" if lang == "es" else ""}">{e(L("atlas", lang))}</a></li></ul>', "</div>"]
    return "\n".join(h)

def page():
    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none'">
<meta name="referrer" content="strict-origin-when-cross-origin">
<title>{e(T["title"][1])} · K Atlas</title>
<meta name="description" content="{e(T["lead"][1])}">
<meta name="theme-color" content="#10120f">
<link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="assets/org.css">
</head>
<body>
<header class="org-top">
  <a class="back" id="back" href="./" data-en="{e(T["back"][1])}" data-es="{e(T["back"][0])}">{e(T["back"][1])}</a>
  <span class="tools">
    <button type="button" id="btn-print" data-en="{e(T["print"][1])}" data-es="{e(T["print"][0])}">{e(T["print"][1])}</button>
    <span class="langtoggle" role="group" aria-label="Language"><button type="button" id="lang-en" lang="en" aria-pressed="true">EN</button><span aria-hidden="true">|</span><button type="button" id="lang-es" lang="es" aria-pressed="false">ES</button></span>
  </span>
</header>
<main class="org">
{html_block("en")}
{html_block("es")}
</main>
<footer class="org-foot"><span data-l="en">{e(T["foot"][1])}</span><span data-l="es" lang="es" hidden>{e(T["foot"][0])}</span> · <a href="https://github.com/fgreyv/kolm3na-atlas/blob/main/docs/organizations.md">Markdown (EN)</a> · <a href="https://github.com/fgreyv/kolm3na-atlas/blob/main/docs/organizaciones.md">Markdown (ES)</a></footer>
<script src="assets/org.js"></script>
</body>
</html>
'''

def verify(book):
    es = (Path(book) / "docs/04-modelo-kolm3na.md").read_text(encoding="utf-8")
    en = (Path(book) / "docs/en/04-kolm3na-model.md").read_text(encoding="utf-8")
    bad = []
    chk = lambda s, txt, tag: bad.append(f"{tag}: {s[:70]}…") if s not in txt else None
    chk(SOUL[0], es, "ES alma"); chk(SOUL[1], en, "EN soul")
    for p in PHASES:
        chk(f"## Fase {p['n']} - {p['es']}", es, "ES fase"); chk(f"## Phase {p['n']} - {p['en']}", en, "EN phase")
        chk(f"Fase {p['n']}: {p['es']}", es, "ES lista"); chk(f"Phase {p['n']}: {p['en']}", en, "EN list")
        chk(p["emph_es"], es, "ES énfasis"); chk(p["emph_en"], en, "EN emphasis")
        chk(p["obj_es"], es, "ES objetivo"); chk(p["obj_en"], en, "EN objective")
    for d in caps():
        chk(f"### {d['name']}", es, "ES capacidad"); chk(f"### {d['name_en']}", en, "EN capacity")
        chk(d["book_quote"], es, "ES cita"); chk(d["book_quote_en"], en, "EN quote")
    return bad

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--book", help="ruta a un clon de fgreyv/mas-carbono-menos-silicio para verificar citas"); a = ap.parse_args()
    if a.book:
        bad = verify(a.book)
        if bad: print("Citas no encontradas en el libro:\n" + "\n".join(bad)); sys.exit(1)
        print("Citas verificadas contra el libro: OK")
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/organizaciones.md").write_text(markdown("es"), encoding="utf-8")
    (ROOT / "docs/organizations.md").write_text(markdown("en"), encoding="utf-8")
    (ROOT / "organizaciones.html").write_text(page(), encoding="utf-8")
    print("docs/organizaciones.md, docs/organizations.md, organizaciones.html")
