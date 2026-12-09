#!/usr/bin/env python3
"""Genera data/economic-complexity.json para la capa «Complejidad Económica + Amenazas por Rubro».

Solo biblioteca estándar (Python 3.9+). No usa credenciales.

Uso:
    python3 scripts/update_economic_complexity.py                 # último año disponible en Harvard
    python3 scripts/update_economic_complexity.py --year 2024     # año fijo
    python3 scripts/update_economic_complexity.py --top 10 --countries CHL,ARG   # prueba rápida

Fuentes (Harvard Growth Lab, Atlas of Economic Complexity, API GraphQL pública):
  Explore   https://atlas.hks.harvard.edu/api/graphql
            - metadata.year                      -> último año publicado
            - productHs92(productLevel 1 y 4)    -> nombres y sector (topParent) de cada producto HS92 4 dígitos + servicios
            - productYear(HS92, nivel 4)         -> PCI del año
            - countryProductYear(HS92, nivel 4)  -> exportaciones por país y producto (bienes + servicios)
  Country Pages  https://atlas.hks.harvard.edu/api/countries/graphql
            - allCountryYear(year)               -> ECI y rank ECI oficiales (solo países del ranking de complejidad)

Salida: data/economic-complexity.json (país ISO3 -> ECI, rank, exportaciones totales, top productos con
participación y PCI, participación por sector). La presión de amenazas por rubro NO se calcula aquí: vive en
data/sector-threat-pressure.json y el navegador la combina, para poder revisarla sin regenerar el comercio.
"""
import argparse, datetime as dt, json, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
EXPLORE = "https://atlas.hks.harvard.edu/api/graphql"
COUNTRIES = "https://atlas.hks.harvard.edu/api/countries/graphql"
UA = {"Content-Type": "application/json",
      "User-Agent": "kolm3na-atlas-updater/1.0 (+https://github.com/fgreyv/kolm3na-atlas)"}
# Traducción de los nombres de servicios (Harvard no publica nombre en español para servicios).
SERVICES_ES = {"travel": "Viajes y turismo", "transport": "Transporte", "ict": "Servicios empresariales (TIC)",
               "financial": "Seguros y finanzas", "unspecified": "Servicios no especificados"}
SECTOR_ES_FIX = {"9": "Otros", "services": "Servicios"}
# Nombres cortos que Harvard publica sin traducir en su campo «nameShortEs».
NAME_ES_FIX = {"9999": "Mercancías no especificadas por tipo"}


def now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def gql(url, query, tries=4):
    body = json.dumps({"query": query}).encode()
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=UA), timeout=120) as r:
                out = json.load(r)
            if out.get("errors"):
                raise RuntimeError(out["errors"][0].get("message"))
            return out["data"]
        except Exception as e:  # noqa: BLE001 — reintento con espera
            if i == tries - 1:
                raise
            print(f"  reintento {i + 1}: {e}", file=sys.stderr)
            time.sleep(3 * (i + 1))


def r4(x):
    return None if x is None else round(float(x), 4)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--year", type=int)
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--countries", help="lista ISO3 separada por comas (por defecto: todos los del atlas)")
    ap.add_argument("--sleep", type=float, default=0.4, help="pausa entre consultas por país (cortesía con la API)")
    a = ap.parse_args()

    meta = gql(EXPLORE, "{ metadata { year lastPublishedDate ingestionDataVersion } }")["metadata"]
    year = a.year or meta["year"]
    print(f"Harvard Atlas: año {year} (publicado {meta['lastPublishedDate']}, versión {meta['ingestionDataVersion']})")

    sec = gql(EXPLORE, "{ productHs92(productLevel:1, servicesClass:unilateral) { productId code nameEn nameEs } }")["productHs92"]
    sectors = {s["productId"]: {"code": s["code"], "name_en": s["nameEn"],
                                "name_es": SECTOR_ES_FIX.get(s["code"], s["nameEs"] or s["nameEn"])} for s in sec}
    prods = gql(EXPLORE, "{ productHs92(productLevel:4, servicesClass:unilateral) { productId code nameEn nameShortEn "
                         "nameShortEs nameEs productType topParent { productId } } }")["productHs92"]
    P = {p["productId"]: p for p in prods}
    pci = {x["productId"]: x["pci"] for x in gql(EXPLORE, "{ productYear(productClass:HS92, servicesClass:unilateral, "
           f"productLevel:4, yearMin:{year}, yearMax:{year}) {{ productId pci }} }}")["productYear"]}

    def skey(p):
        """Clave de rubro: sector Harvard para bienes; categoría propia para cada servicio (svc_*)."""
        if p["productType"] == "service":
            return "svc_" + p["code"]
        if p["code"].startswith("71"):  # HS 71: oro, plata, diamantes, joyería -> rubro propio (minería + manufactura)
            return "2p"
        return sectors[p["topParent"]["productId"]]["code"]

    loc = gql(EXPLORE, "{ locationCountry { countryId iso3Code nameEn formerCountry } }")["locationCountry"]
    eci = {x["location"]["code"]: x for x in gql(COUNTRIES, f"{{ allCountryYear(year:{year}) {{ location {{ code "
           "isInComplexityRankings } eci eciRank } }")["allCountryYear"]}
    locs = gql(COUNTRIES, "{ allLocations(level:country) { code hasReportedServicesLastYear hasReportedServicesInAnyYear } }")["allLocations"]
    serv = {x["code"]: x["hasReportedServicesLastYear"] for x in locs}

    wanted = set(a.countries.split(",")) if a.countries else None
    if wanted is None:
        wanted = set(json.loads((DATA / "rankings.json").read_text())["countries"])
        wanted |= {f["properties"]["id"] for f in json.loads((DATA / "countries.geojson").read_text())["features"]}
    out, missing = {}, []
    todo = [l for l in loc if l["iso3Code"] in wanted and not l["formerCountry"]]
    for n, l in enumerate(sorted(todo, key=lambda x: x["iso3Code"]), 1):
        iso, cid = l["iso3Code"], int(l["countryId"].split("-")[1])
        rows = gql(EXPLORE, f"{{ countryProductYear(countryId:{cid}, productClass:HS92, servicesClass:unilateral, "
                            f"productLevel:4, yearMin:{year}, yearMax:{year}) {{ productId exportValue }} }}")["countryProductYear"]
        rows = [r for r in rows if r["exportValue"] and r["exportValue"] > 0 and r["productId"] in P]
        total = sum(r["exportValue"] for r in rows)
        if not total:
            missing.append(iso); continue
        by_sec = {}
        for r in rows:
            s = skey(P[r["productId"]])
            by_sec[s] = by_sec.get(s, 0) + r["exportValue"]
        rows.sort(key=lambda r: -r["exportValue"])
        top = []
        for r in rows[:a.top]:
            p = P[r["productId"]]
            scode = skey(p)
            name = SERVICES_ES.get(p["code"]) if p["productType"] == "service" else NAME_ES_FIX.get(p["code"]) or p["nameShortEs"] or p["nameShortEn"]
            full = None if p["productType"] == "service" else p["nameEs"]
            top.append({"code": p["code"], "name_es": name, "name_es_full": full if full and full != name else None, "name_en": p["nameShortEn"] or p["nameEn"],
                        "sector": scode, "type": p["productType"], "share": r4(r["exportValue"] / total),
                        "export_usd": round(r["exportValue"]), "pci": r4(pci.get(r["productId"]))})
            if not top[-1]["name_es_full"]:
                del top[-1]["name_es_full"]
        shares = [r["exportValue"] / total for r in rows]
        e = eci.get(iso)
        ranked = bool(e and e["location"].get("isInComplexityRankings") and e.get("eciRank"))
        out[iso] = {"name_en": l["nameEn"], "year": year,
                    "eci": r4(e["eci"]) if ranked else None, "eci_rank": e["eciRank"] if ranked else None,
                    "in_rankings": ranked, "services_reported": serv.get(iso),
                    "exports_usd": round(total), "n_products": len(rows),
                    "hhi": r4(sum(s * s for s in shares)), "top_share": r4(sum(shares[:a.top])),
                    "sector_shares": {k: r4(v / total) for k, v in sorted(by_sec.items(), key=lambda kv: -kv[1])},
                    "top": top}
        print(f"[{n}/{len(todo)}] {iso} productos={len(rows)} ECI={out[iso]['eci']} rank={out[iso]['eci_rank']}")
        time.sleep(a.sleep)

    n_rank = sum(1 for v in eci.values() if v.get("eciRank"))
    doc = {
        "generated": now(),
        "source": {
            "name": "Harvard Growth Lab — Atlas of Economic Complexity",
            "url": "https://atlas.hks.harvard.edu/",
            "api": [EXPLORE, COUNTRIES],
            "classification": "HS 1992 (HS92), 4 dígitos, más 5 categorías de servicios (unilateral)",
            "year": year, "n_ranked": None, "published": meta["lastPublishedDate"], "data_version": meta["ingestionDataVersion"],
            "eci": f"ECI y rank del ranking oficial de complejidad (Country Pages API, {n_rank} países). "
                   "Los países fuera del ranking quedan con eci = null.",
            "pci": "PCI del año (productYear, HS92 4 dígitos). Servicios: PCI si Harvard lo publica.",
            "license": "Datos comerciales del Atlas publicados en Harvard Dataverse bajo CC0 1.0 (doi:10.7910/DVN/T4CHWJ); Harvard pide citar: Growth Lab at Harvard University. The Atlas of Economic Complexity. https://atlas.hks.harvard.edu",
            "notes": "Rubros: 10 sectores de bienes de Harvard (0–9; el capítulo HS 71 se separa del sector 2 como «2p»: oro, plata, diamantes y joyería) y las 5 categorías de servicios (svc_*). share = exportación del producto / exportación total del país (bienes + servicios informados) en el año.",
        },
        "sectors": {**{v["code"]: {"name_es": v["name_es"] + (" (sin HS 71)" if v["code"] == "2" else ""), "name_en": v["name_en"]}
                       for v in sectors.values() if v["code"] != "services"},
                    "2p": {"name_es": "Piedras y metales preciosos (HS 71)", "name_en": "Precious stones and metals (HS 71)", "group": "2"},
                    **{"svc_" + p["code"]: {"name_es": SERVICES_ES.get(p["code"], p["nameEn"]), "name_en": p["nameEn"], "group": "services"}
                       for p in prods if p["productType"] == "service"}},
        "missing": sorted(missing),
        "countries": dict(sorted(out.items())),
    }
    doc["source"]["n_ranked"] = n_rank
    if len(out) < (len(wanted) * 0.5 if not a.countries else 1):
        print(f"ERROR: solo {len(out)} países; no se sobrescribe", file=sys.stderr); return 1
    (DATA / "economic-complexity.json").write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(f"OK data/economic-complexity.json: {len(out)} países; sin datos: {', '.join(missing) or '—'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
