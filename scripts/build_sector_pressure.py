#!/usr/bin/env python3
"""Genera data/sector-threat-pressure.json: presión de amenazas por rubro exportador (0–1). EXPLORATORIO / PROXY.

Solo biblioteca estándar. Los conteos y porcentajes de cada fuente están transcritos abajo (SOURCES) desde
los documentos citados; para actualizar, edita SOURCES con la nueva edición y vuelve a ejecutar:

    python3 scripts/build_sector_pressure.py

Fórmula (documentada también en el JSON y en la sección Metodología del atlas):
  1. Para cada fuente f e industria i:      p_f(i) = valor_f(i) / max_j valor_f(j)      (0–1, relativo a la
     industria más atacada en esa fuente; como es una razón, da igual usar conteos o porcentajes).
  2. Para cada rubro Harvard r y fuente f:  p_f(r) = promedio de p_f(i) de las industrias del cruce (CROSSWALK).
     Si la fuente no publica ninguna industria del cruce, p_f(r) = null (no se imputa).
  3. Presión(r) = promedio de los p_f(r) disponibles. Si ninguna fuente aporta, Presión(r) = null («sin dato»).
"""
import datetime as dt, json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SOURCES = {
    "ibm_xforce_2026": {
        "name": "IBM X-Force Threat Intelligence Index 2026",
        "url": "https://www.ibm.com/reports/threat-intelligence",
        "data_period": "año calendario 2025 (casos de respuesta a incidentes de X-Force)",
        "data_period_en": "calendar year 2025 (X-Force incident response cases)",
        "published": "2026-02-25",
        "metric": "% de incidentes por industria (secciones «Industry trends»)",
        "metric_en": "% of incidents by industry («Industry trends» sections)",
        "scope": "global", "scope_en": "global",
        "values": {"Manufacturing": 27.7, "Finance and insurance": 27, "Professional, business and consumer services": 9,
                   "Energy": 8, "Transportation": 8, "Retail": 6, "Wholesale": 6, "Healthcare": 4, "Government": 3},
    },
    "verizon_dbir_2026": {
        "name": "Verizon 2026 Data Breach Investigations Report (DBIR)",
        "url": "https://www.verizon.com/business/resources/T26/reports/2026-dbir-data-breach-investigations-report.pdf",
        "data_period": "1 nov 2024 – 31 oct 2025", "data_period_en": "1 Nov 2024 – 31 Oct 2025",
        "published": "2026",
        "metric": "Número de incidentes por industria NAICS (Tabla 3, columna Incidents/Total; se excluye «Unknown»)",
        "metric_en": "Number of incidents by NAICS industry (Table 3, Incidents/Total column; «Unknown» excluded)",
        "scope": "global (corpus de contribuyentes de Verizon)", "scope_en": "global (Verizon contributor corpus)",
        "values": {"Accommodation (72)": 319, "Administrative (56)": 422, "Agriculture (11)": 223, "Construction (23)": 843,
                   "Education (61)": 1302, "Entertainment (71)": 587, "Finance (52)": 3809, "Healthcare (62)": 1492,
                   "Information (51)": 1703, "Management (55)": 103, "Manufacturing (31–33)": 3627, "Mining (21)": 72,
                   "Other Services (81)": 900, "Professional (54)": 3578, "Public Administration (92)": 3634,
                   "Real Estate (53)": 505, "Retail (44–45)": 997, "Transportation (48–49)": 689, "Utilities (22)": 638,
                   "Wholesale (42)": 1057},
    },
    "ransomware_live_2025": {
        "name": "ransomware.live — Ransomware Statistics 2025 (Sector Activity)",
        "url": "https://www.ransomware.live/stats/2025",
        "data_period": "1 ene – 31 dic 2025", "data_period_en": "1 Jan – 31 Dec 2025",
        "published": "consultado 2026-12-09",
        "metric": "Víctimas publicadas en sitios de filtración de ransomware por sector (12 sectores que muestra la página)",
        "metric_en": "Victims posted on ransomware leak sites by sector (the 12 sectors shown on the page)",
        "scope": "global (reclamos de grupos de ransomware; no verificados caso a caso)", "scope_en": "global (ransomware group claims; not verified case by case)",
        "values": {"Manufacturing": 1570, "Professional Services": 1245, "Technology": 1230, "Retail & E-Commerce": 719,
                   "Healthcare": 644, "Financial Services": 516, "Transportation": 383, "Education": 353,
                   "Government & Defense": 348, "Agriculture and Food Production": 315, "Energy & Utilities": 235,
                   "Hospitality": 234},
    },
}

MFG = {"ibm_xforce_2026": ["Manufacturing"], "verizon_dbir_2026": ["Manufacturing (31–33)"], "ransomware_live_2025": ["Manufacturing"]}
CROSSWALK = {
    "0": dict(MFG, _why="Textiles, confección, calzado y muebles = manufactura (NAICS 313–316, 337)."),
    "1": {"verizon_dbir_2026": ["Agriculture (11)"], "ransomware_live_2025": ["Agriculture and Food Production"],
          "_why": "Agro, alimentos, madera y papel ≈ agricultura y producción de alimentos. IBM no publica esa industria (null). "
                  "Aproximación: parte del sector Harvard (alimentos procesados, papel) es manufactura."},
    "2": dict(MFG, _why="Piedra, yeso, cemento, cerámica y vidrio (HS 68–70) = manufactura de minerales no metálicos (NAICS 327)."),
    "2p": {"ibm_xforce_2026": ["Manufacturing", "Energy"], "verizon_dbir_2026": ["Manufacturing (31–33)", "Mining (21)"],
           "ransomware_live_2025": ["Manufacturing", "Energy & Utilities"],
           "_why": "Oro, plata, diamantes y joyería (HS 71): mezcla de extracción minera (NAICS 21) y refinación/joyería "
                   "(NAICS 3314, 3399); se promedia minería/energía y manufactura. IBM y ransomware.live no separan minería: se usa «Energy»."},
    "3": {"ibm_xforce_2026": ["Energy"], "verizon_dbir_2026": ["Mining (21)"], "ransomware_live_2025": ["Energy & Utilities"],
          "_why": "Combustibles, minerales metalíferos y sales = extracción minera y de hidrocarburos (NAICS 21) / energía."},
    "4": dict(MFG, _why="Metales (fundición, refinación, productos metálicos) = manufactura (NAICS 331–332)."),
    "5": dict(MFG, _why="Químicos, farmacéuticos y plásticos = manufactura (NAICS 325–326)."),
    "6": dict(MFG, _why="Vehículos de transporte = manufactura de equipo de transporte (NAICS 336), no el sector transporte."),
    "7": dict(MFG, _why="Maquinaria e instrumentos = manufactura (NAICS 333, 3345)."),
    "8": dict(MFG, _why="Electrónicos = manufactura de equipos de computación y electrónica (NAICS 334)."),
    "9": {"_why": "«Otros» es heterogéneo (incluye discrepancias de datos comerciales, XXXX): sin cruce defendible → sin dato."},
    "svc_travel": {"verizon_dbir_2026": ["Accommodation (72)"], "ransomware_live_2025": ["Hospitality"],
                   "_why": "Viajes y turismo ≈ alojamiento y hospitalidad. IBM no la publica (null)."},
    "svc_transport": {"ibm_xforce_2026": ["Transportation"], "verizon_dbir_2026": ["Transportation (48–49)"],
                      "ransomware_live_2025": ["Transportation"], "_why": "Servicios de transporte = transporte y logística."},
    "svc_ict": {"ibm_xforce_2026": ["Professional, business and consumer services"],
                "verizon_dbir_2026": ["Professional (54)", "Information (51)"],
                "ransomware_live_2025": ["Professional Services", "Technology"],
                "_why": "Servicios empresariales y TIC (código Harvard «ict») = servicios profesionales + información/tecnología."},
    "svc_financial": {"ibm_xforce_2026": ["Finance and insurance"], "verizon_dbir_2026": ["Finance (52)"],
                      "ransomware_live_2025": ["Financial Services"], "_why": "Seguros y finanzas = finanzas y seguros."},
    "svc_unspecified": {"_why": "Servicios no especificados: sin cruce defendible → sin dato."},
}


WHY_EN = {
    "0": "Textiles, apparel, footwear and furniture = manufacturing (NAICS 313–316, 337).",
    "1": "Agriculture, food, wood and paper ≈ agriculture and food production. IBM does not publish this industry (null). Approximation: part of the Harvard sector (processed food, paper) is manufacturing.",
    "2": "Stone, plaster, cement, ceramics and glass (HS 68–70) = non-metallic mineral manufacturing (NAICS 327).",
    "2p": "Gold, silver, diamonds and jewellery (HS 71): a mix of mining (NAICS 21) and refining/jewellery (NAICS 3314, 3399); mining/energy and manufacturing are averaged. IBM and ransomware.live do not separate mining: «Energy» is used.",
    "3": "Fuels, metal ores and salts = mining and hydrocarbon extraction (NAICS 21) / energy.",
    "4": "Metals (smelting, refining, metal products) = manufacturing (NAICS 331–332).",
    "5": "Chemicals, pharmaceuticals and plastics = manufacturing (NAICS 325–326).",
    "6": "Transport vehicles = transportation equipment manufacturing (NAICS 336), not the transportation sector.",
    "7": "Machinery and instruments = manufacturing (NAICS 333, 3345).",
    "8": "Electronics = computer and electronic product manufacturing (NAICS 334).",
    "9": "«Other» is heterogeneous (includes trade-data discrepancies, XXXX): no defensible crosswalk → no data.",
    "svc_travel": "Travel and tourism ≈ accommodation and hospitality. IBM does not publish it (null).",
    "svc_transport": "Transport services = transportation and logistics.",
    "svc_ict": "Business and ICT services (Harvard code «ict») = professional services + information/technology.",
    "svc_financial": "Insurance and finance = finance and insurance.",
    "svc_unspecified": "Unspecified services: no defensible crosswalk → no data.",
}


def main():
    norm = {}
    for k, s in SOURCES.items():
        mx = max(s["values"].values())
        norm[k] = {i: round(v / mx, 4) for i, v in s["values"].items()}
    out = {}
    for r, cw in CROSSWALK.items():
        per = {}
        for k in SOURCES:
            inds = cw.get(k)
            per[k] = round(sum(norm[k][i] for i in inds) / len(inds), 4) if inds else None
        vals = [v for v in per.values() if v is not None]
        out[r] = {"pressure": round(sum(vals) / len(vals), 3) if vals else None, "n_sources": len(vals),
                  "by_source": per, "crosswalk": {k: v for k, v in cw.items() if not k.startswith("_")}, "rationale": cw["_why"],
                  "rationale_en": WHY_EN[r]}
    doc = {
        "generated": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "status": "EXPLORATORIO / PROXY. Presión relativa de ataques por industria a nivel GLOBAL (no por país). No es una métrica oficial.",
        "formula": ["p_f(i) = valor_f(i) / max_j valor_f(j)  (por fuente f, industria i)",
                    "p_f(r) = promedio de p_f(i) de las industrias del cruce del rubro r (null si la fuente no las publica)",
                    "Presión(r) = promedio de los p_f(r) disponibles; null = «sin dato»",
                    "Exposición sectorial del país = Σ_r participación_r · Presión(r) / Σ_r participación_r  (solo rubros con Presión; "
                    "se informa la cobertura = Σ participación con dato)"],
        "context_not_used": {
            "name": "ENISA Threat Landscape 2025 (jul 2024 – jun 2025, UE)",
            "url": "https://www.enisa.europa.eu/sites/default/files/2025-11/ENISA%20Threat%20Landscape%202025.pdf",
            "why": "No entra al cálculo: cubre solo la UE y su ranking está dominado por DDoS hacktivista contra la administración "
                   "pública (38,2 %), que no es un rubro exportador; normalizar contra ese máximo distorsionaría el resto. "
                   "Le siguen transporte 7,5 %, infraestructura digital 4,8 %, finanzas 4,5 % y manufactura 2,9 %.",
            "why_en": "Not used in the calculation: it covers only the EU and its ranking is dominated by hacktivist DDoS against "
                      "public administration (38.2%), which is not an export sector; normalising against that maximum would distort the rest. "
                      "It is followed by transport 7.5%, digital infrastructure 4.8%, finance 4.5% and manufacturing 2.9%.",
        },
        "sources": SOURCES, "normalized": norm, "sectors": out,
    }
    (ROOT / "data" / "sector-threat-pressure.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n")
    for r, v in out.items():
        print(f"{r:16} {v['pressure']}  {v['by_source']}")


if __name__ == "__main__":
    main()
