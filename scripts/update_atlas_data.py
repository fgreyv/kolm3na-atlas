#!/usr/bin/env python3
"""Refresca los datos del Atlas Kolm3na (solo biblioteca estándar de Python 3.9+).

Uso:
    python3 scripts/update_atlas_data.py            # todo: NCSI + KEV + Cloudflare + rankings.json
    python3 scripts/update_atlas_data.py --only kev # solo una fuente (ncsi | kev | cloudflare | merge)
    python3 scripts/update_atlas_data.py --geo ne_110m_admin_0_countries.geojson  # regenera data/countries.geojson

Fuentes:
  NCSI  https://ncsi.ega.ee/ncsi-index/  (tabla HTML pública; se extrae rank, NCSI y DDL)
  KEV   https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  CF    https://www.cloudflarestatus.com/api/v2/summary.json e incidents.json
  GCI   data/gci2024_profiles.json (transcrito a mano del informe ITU 2024; no se descarga:
        el informe es un PDF estático con los perfiles como imágenes)
No usa credenciales ni secretos.
"""
import argparse, datetime as dt, html, json, re, sys, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
UA = {"User-Agent": "kolm3na-atlas-updater/1.0 (+https://github.com/fgreyv/kolm3na-atlas)"}
NCSI_URL = "https://ncsi.ega.ee/ncsi-index/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CF_SUMMARY = "https://www.cloudflarestatus.com/api/v2/summary.json"
CF_INCIDENTS = "https://www.cloudflarestatus.com/api/v2/incidents.json"
KEV_FIELDS = ["cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
              "dueDate", "knownRansomwareCampaignUse"]


def now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return r.read().decode("utf-8")


def save(name, obj):
    (DATA / name).write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print("ok", name)


def iso2to3():
    m = {c["alpha-2"]: c["alpha-3"] for c in json.loads((DATA / "iso3166.json").read_text())}
    m["XK"] = "KOS"  # Kosovo (código usuario, igual que Natural Earth ADM0_A3)
    return m


def update_ncsi():
    s = get(NCSI_URL)
    rows = re.findall(r"<tr>\s*<td>(\d+)\.</td>.*?/country/([a-z]{2})/\"[^>]*>([^<]+)</a></td>"
                      r"\s*<td class=\"blue-frame\"><strong[^>]*>([\d.]+)</strong>(.*?)</tr>", s, re.S)
    m = iso2to3(); out = {}
    for rank, iso2, name, score, rest in rows:
        ddl = re.search(r'<span class="value-size">([\d.]+)</span>', rest)
        iso3 = m.get(iso2.upper())
        if not iso3:
            print("sin ISO3 para", iso2, name, file=sys.stderr); continue
        out[iso3] = {"name": html.unescape(name).strip(), "rank": int(rank), "score": float(score),
                     "ddl": float(ddl.group(1)) if ddl else None}
    if len(out) < 100:
        sys.exit(f"NCSI: solo {len(out)} filas; ¿cambió el HTML? No se sobrescribe.")
    save("ncsi.json", {"source": NCSI_URL, "retrieved": now(), "count": len(out), "countries": out})


def update_kev():
    d = json.loads(get(KEV_URL))
    vul = [{k: v.get(k) for k in KEV_FIELDS} for v in d["vulnerabilities"]]
    save("kev.json", {"title": d.get("title"), "catalogVersion": d.get("catalogVersion"),
                      "dateReleased": d.get("dateReleased"), "count": len(vul),
                      "snapshotRetrieved": now(), "source": KEV_URL, "vulnerabilities": vul})


def update_cloudflare():
    s = json.loads(get(CF_SUMMARY)); s["snapshotRetrieved"] = now(); save("cloudflare-summary.json", s)
    i = json.loads(get(CF_INCIDENTS))
    for inc in i.get("incidents", []):  # recorta cuerpo de updates para aligerar
        inc["incident_updates"] = [{"status": u.get("status"), "created_at": u.get("created_at")}
                                   for u in inc.get("incident_updates", [])[:3]]
    i["snapshotRetrieved"] = now(); save("cloudflare-incidents.json", i)


def merge():
    ncsi = json.loads((DATA / "ncsi.json").read_text())
    gci = json.loads((DATA / "gci2024_profiles.json").read_text())
    names = {}
    geo = DATA / "countries.geojson"
    if geo.exists():
        for f in json.loads(geo.read_text())["features"]:
            p = f["properties"]; names[p["id"]] = p
    out = {}
    for iso3 in set(ncsi["countries"]) | set(gci["countries"]):
        n = ncsi["countries"].get(iso3); g = gci["countries"].get(iso3)
        gscore = None
        if g:
            gscore = g.get("overall") if g.get("pillars") is None else round(sum(g["pillars"]), 2)
        out[iso3] = {
            "name": (names.get(iso3) or {}).get("name_es") or (n or {}).get("name") or iso3,
            "name_en": (n or {}).get("name") or (names.get(iso3) or {}).get("name"),
            "ncsi": n["score"] if n else None, "ncsi_rank": n["rank"] if n else None,
            "gci": gscore, "gci_tier": g["tier"] if g else None,
            "gci_pillars": g.get("pillars") if g else None, "gci_page": g.get("page") if g else None,
            "note": g.get("note") if g else None,
        }
    save("rankings.json", {
        "generated": now(),
        "sources": {
            "ncsi": {"url": NCSI_URL, "retrieved": ncsi["retrieved"], "publisher": "e-Governance Academy (Estonia)"},
            "gci": {"url": gci["source"], "transcribed": gci["transcribed"], "publisher": "ITU, Global Cybersecurity Index 2024 (5.ª ed.)"},
        },
        "countries": dict(sorted(out.items())),
    })


def build_geo(path):
    g = json.loads(Path(path).read_text())
    def r(c):
        return [r(x) for x in c] if isinstance(c[0], list) else [round(c[0], 2), round(c[1], 2)]
    feats = []
    for f in g["features"]:
        p = f["properties"]
        iso3 = p["ISO_A3_EH"] if p["ISO_A3_EH"] != "-99" else p["ADM0_A3"]
        if iso3 == "ATA":
            continue
        feats.append({"type": "Feature", "properties": {"id": iso3, "name": p["NAME"], "name_es": p.get("NAME_ES") or p["NAME"],
                      "continent": p["CONTINENT"]},
                      "geometry": {"type": f["geometry"]["type"], "coordinates": r(f["geometry"]["coordinates"])}})
    save("countries.geojson", {"type": "FeatureCollection", "source": "Natural Earth 1:110m Admin 0 Countries v5.1.2 (dominio público)", "features": feats})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=["ncsi", "kev", "cloudflare", "merge"])
    ap.add_argument("--geo")
    a = ap.parse_args()
    if a.geo:
        build_geo(a.geo); sys.exit()
    steps = {"ncsi": update_ncsi, "kev": update_kev, "cloudflare": update_cloudflare, "merge": merge}
    for k, fn in steps.items():
        if a.only in (None, k) or (a.only == "ncsi" and k == "merge"):
            fn()
