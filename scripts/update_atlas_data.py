#!/usr/bin/env python3
"""Refresca los datos del Atlas K de Complejidad Cibernética (solo biblioteca estándar de Python 3.9+).

Uso:
    python3 scripts/update_atlas_data.py            # todo: NCSI + KEV + Cloudflare + rankings.json
    python3 scripts/update_atlas_data.py --only kev # solo una fuente (ncsi | kev | cloudflare | merge)
    python3 scripts/update_atlas_data.py --geo ne_110m_admin_0_countries.geojson  # regenera data/countries.geojson

Fuentes:
  NCSI  https://ncsi.ega.ee/ncsi-index/  (tabla HTML pública; se extrae rank, NCSI y DDL)
  KEV   https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  CF    https://www.cloudflarestatus.com/api/v2/summary.json e incidents.json
  NCSI detalle  https://ncsi.ega.ee/country/<iso2>/ (12 indicadores; --only ncsi-detail, lento)
  GCI   https://data360.worldbank.org/en/int/dataset/ITU_GCI (CSV por indicador: total, 5 pilares, 19 subindicadores)
        data/gci2024_profiles.json = transcripción manual de perfiles del PDF, usada como verificación cruzada
No usa credenciales ni secretos.
"""
import argparse, datetime as dt, html, json, os, re, sys, urllib.request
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


STAMP_KEYS = {"retrieved", "detail_retrieved", "snapshotRetrieved", "generated"}
# Cloudflare Status cambia "updated_at" de la página y de componentes aunque no cambie ningún estado;
# se ignora al comparar. Los cambios de estado (status) sí cuentan.
STATUS = {}  # archivo -> "nuevo" | "actualizado" | "sin cambios" | "rechazado"


IGNORE_CF_UPDATED = False


def _ts(x):
    return dt.datetime.fromisoformat(str(x).replace("Z", "+00:00")).timestamp()


def _strip(o):
    if isinstance(o, dict):
        return {k: _strip(v) for k, v in o.items() if k not in STAMP_KEYS and not (IGNORE_CF_UPDATED and k == "updated_at")}
    if isinstance(o, list):
        return [_strip(v) for v in o]
    return o


def save(name, obj):
    """Escribe solo si el contenido cambió (ignorando sellos de tiempo). Así un refresco sin novedades
    no genera commits y el sello indica cuándo cambió la fuente por última vez."""
    path = DATA / name
    global IGNORE_CF_UPDATED
    IGNORE_CF_UPDATED = name.startswith("cloudflare-")
    if path.exists():
        try:
            if _strip(json.loads(path.read_text(encoding="utf-8"))) == _strip(obj):
                STATUS[name] = "sin cambios"; print("sin cambios", name); return
            STATUS[name] = "actualizado"
        except Exception:  # noqa: BLE001  archivo previo ilegible: se reemplaza
            STATUS[name] = "nuevo"
    else:
        STATUS[name] = "nuevo"
    path.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print("ok", name)


def reject(name, reason):
    STATUS[name] = "rechazado"; print(f"RECHAZADO {name}: {reason}. Se conserva el archivo anterior.", file=sys.stderr)


def prev_count(name, *keys):
    try:
        d = json.loads((DATA / name).read_text(encoding="utf-8"))
        for k in keys:
            d = d[k]
        return len(d) if isinstance(d, (list, dict)) else d
    except Exception:  # noqa: BLE001
        return None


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
    prev = prev_count("ncsi.json", "countries")
    if len(out) < 100 or (prev and len(out) < 0.9 * prev):
        reject("ncsi.json", f"solo {len(out)} filas (antes {prev}); ¿cambió el HTML?"); return
    save("ncsi.json", {"source": NCSI_URL, "retrieved": now(), "count": len(out), "countries": out})


NCSI_CATS = ["policy", "global_contribution", "education", "research", "cii", "digital_enablers",
             "threat_analysis", "personal_data", "incident_response", "crisis_management", "cybercrime", "military"]


def update_ncsi_detail():
    """Descarga la ficha de cada país en ncsi.ega.ee y extrae los 12 indicadores (puntos/máx.)."""
    import time
    s = get(NCSI_URL)
    codes = re.findall(r'<td class="truncate-cell"><a href="/country/([a-z]{2})/">', s)
    m = iso2to3(); out = {}; problems = []
    for iso2 in codes:
        url = f"https://ncsi.ega.ee/country/{iso2}/"
        try:
            t = get(url)
        except Exception as e:  # noqa: BLE001
            problems.append(f"{iso2}: {e}"); continue
        t = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"<[sS][cC][rR][iI][pP][tT]\b.*?</[sS][cC][rR][iI][pP][tT][^>]*>", "", t, flags=re.S))))
        cats = re.findall(r"(\d{1,2})\. ([A-Z][A-Z ,&\-]+?) (\d+)/(\d+) (\d+)%", t)
        head = re.search(r"(\d+)\. [^0-9]+? ([\d.]+) \d+ (?:st|nd|rd|th) National Cyber Security Index", t)
        upd = re.search(r"Version (\d{1,2} \w{3} \d{4})", t)
        if len(cats) != 12:
            problems.append(f"{iso2}: {len(cats)} categorías"); continue
        pts = sum(int(c[2]) for c in cats); mx = sum(int(c[3]) for c in cats)
        out[m.get(iso2.upper(), iso2.upper())] = {
            "rank": int(head.group(1)) if head else None, "score": float(head.group(2)) if head else None,
            "points": pts, "max": mx, "version": upd.group(1) if upd else None,
            "categories": {k: round(100 * int(c[2]) / int(c[3]), 2) for k, c in zip(NCSI_CATS, cats)},
            "raw": [[int(c[2]), int(c[3])] for c in cats]}
        time.sleep(0.4)
    prev = prev_count("ncsi_detail.json", "countries")
    if len(out) < 100 or (prev and len(out) < 0.9 * prev):
        reject("ncsi_detail.json", f"solo {len(out)} fichas (antes {prev}); problemas: {problems[:5]}"); return
    if problems:
        print(f"aviso ncsi-detail: {len(problems)} fichas con problemas: {problems[:10]}", file=sys.stderr)
    save("ncsi_detail.json", {"source": "https://ncsi.ega.ee/country/<iso2>/", "retrieved": now(),
                              "categories": NCSI_CATS, "count": len(out), "problems": problems, "countries": out})


WB = "https://data360files.worldbank.org/data360-data/data/ITU_GCI/ITU_GCI_{}.csv"
GCI_PILLARS = {"legal": "LEGL_SCRE", "technical": "TECH_SCORE", "organizational": "ORG_SCORE",
               "capacity": "CDS_SCORE", "cooperation": "COOP_SCORE"}
GCI_SUB = {"LS1": "LEGL_CBRCR_SUBS", "LS2": "LEGL_CBRCR_REG", "TS1": "TECH_NAT_CCC", "TS2": "TECH_SECT_CCC",
           "TS3": "TECH_NTNL_FRMW", "OS1": "ORG_NTNL_STR", "OS2": "ORG_RSP_AGNC", "OS3": "ORG_CYB_MET",
           "CDS1": "CDS_PUB_CYB_AWE", "CDS2": "CDS_CYB_PROF_TRAIN", "CDS3": "CDS_GOV_ACAD", "CDS4": "CDS_RND_PROG",
           "CDS5": "CDS_NAT_CYB_IND", "CDS6": "CDS_GOV_MCNSM", "CS1": "COOP_BLTRL_AGR", "CS2": "COOP_GOV_INT_PART",
           "CS3": "COOP_CYB_MULT_AGR", "CS4": "COOP_PPPS", "CS5": "COOP_INTER_AGNCY"}


def tier(x):
    return "T1" if x >= 95 else "T2" if x >= 85 else "T3" if x >= 55 else "T4" if x >= 20 else "T5"


def update_gci():
    """ITU GCI 2024 (datos ITU redistribuidos por el Banco Mundial, Data360, dataset ITU_GCI)."""
    import csv, io
    vals = {}
    for code in ["GCI_OVRL_SCRE"] + list(GCI_PILLARS.values()) + list(GCI_SUB.values()):
        for row in csv.DictReader(io.StringIO(get(WB.format(code)))):
            if row["TIME_PERIOD"] == "2024" and row["OBS_VALUE"] != "":
                vals.setdefault(row["REF_AREA"], {"_name": row["REF_AREA_LABEL"]})[code] = float(row["OBS_VALUE"])
    out = {}
    for iso3, v in vals.items():
        pil = {k: round(v[c], 2) for k, c in GCI_PILLARS.items()}
        total = round(v["GCI_OVRL_SCRE"], 2)
        if abs(sum(pil.values()) - total) > 0.06:
            print("aviso: suma de pilares != total", iso3, file=sys.stderr)
        out[iso3] = {"name": v["_name"], "overall": total, "tier": tier(v["GCI_OVRL_SCRE"]), "pillars": pil,
                     "sub": {k: round(v[c], 4) for k, c in GCI_SUB.items() if c in v}}
    prev = prev_count("gci2024.json", "countries")
    bad = [k for k, v in out.items() if abs(sum(v["pillars"].values()) - v["overall"]) > 0.06]
    if len(out) < 190 or (prev and len(out) < 0.9 * prev) or len(bad) > 5:
        reject("gci2024.json", f"{len(out)} países (antes {prev}), {len(bad)} con suma de pilares != total"); return
    save("gci2024.json", {"source": "https://data360.worldbank.org/en/int/dataset/ITU_GCI",
                          "files": WB.format("<INDICADOR>"), "original": "ITU, Global Cybersecurity Index 2024",
                          "license": "CC BY-NC-SA 3.0 IGO", "retrieved": now(), "count": len(out), "countries": out})


def update_kev():
    d = json.loads(get(KEV_URL))
    vul = [{k: v.get(k) for k in KEV_FIELDS} for v in d.get("vulnerabilities", []) if v.get("cveID")]
    prev = prev_count("kev.json", "vulnerabilities")
    if len(vul) < 1000 or (prev and len(vul) < 0.9 * prev) or d.get("count", len(vul)) != len(d.get("vulnerabilities", [])):
        reject("kev.json", f"{len(vul)} vulnerabilidades (antes {prev})"); return
    # El CDN de CISA puede servir versiones antiguas en caché: nunca retroceder a un catálogo anterior.
    try:
        old_rel = json.loads((DATA / "kev.json").read_text(encoding="utf-8")).get("dateReleased")
    except Exception:  # noqa: BLE001
        old_rel = None
    new_rel = d.get("dateReleased")
    if old_rel and new_rel and _ts(new_rel) < _ts(old_rel):
        reject("kev.json", f"versión en caché más antigua ({new_rel}) que la guardada ({old_rel})"); return
    save("kev.json", {"title": d.get("title"), "catalogVersion": d.get("catalogVersion"),
                      "dateReleased": d.get("dateReleased"), "count": len(vul),
                      "snapshotRetrieved": now(), "source": KEV_URL, "vulnerabilities": vul})


def update_cloudflare():
    s = json.loads(get(CF_SUMMARY))
    prev = prev_count("cloudflare-summary.json", "components")
    if len(s.get("components", [])) < 100 or (prev and len(s["components"]) < 0.7 * prev):
        reject("cloudflare-summary.json", f"{len(s.get('components', []))} componentes (antes {prev})")
    else:
        s["snapshotRetrieved"] = now(); save("cloudflare-summary.json", s)
    i = json.loads(get(CF_INCIDENTS))
    if not isinstance(i.get("incidents"), list):
        reject("cloudflare-incidents.json", "sin lista de incidentes"); return
    for inc in i.get("incidents", []):  # recorta cuerpo de updates para aligerar
        inc["incident_updates"] = [{"status": u.get("status"), "created_at": u.get("created_at")}
                                   for u in inc.get("incident_updates", [])[:3]]
    i["snapshotRetrieved"] = now(); save("cloudflare-incidents.json", i)


def merge():
    ncsi = json.loads((DATA / "ncsi.json").read_text())
    det = json.loads((DATA / "ncsi_detail.json").read_text()) if (DATA / "ncsi_detail.json").exists() else {"countries": {}}
    gci = json.loads((DATA / "gci2024.json").read_text())
    prof = json.loads((DATA / "gci2024_profiles.json").read_text())["countries"]
    small = json.loads((DATA / "small-states.json").read_text())
    names = {}
    for f in json.loads((DATA / "countries.geojson").read_text())["features"]:
        names[f["properties"]["id"]] = f["properties"]
    names.update(small)
    order = ["legal", "technical", "organizational", "capacity", "cooperation"]
    if any(v == "rechazado" for k, v in STATUS.items() if k in ("ncsi.json", "gci2024.json", "ncsi_detail.json")):
        reject("rankings.json", "una fuente de rankings fue rechazada"); return
    out = {}
    for iso3 in sorted(set(ncsi["countries"]) | set(gci["countries"])):
        n = ncsi["countries"].get(iso3); g = gci["countries"].get(iso3); d = det["countries"].get(iso3)
        notes = []
        p = prof.get(iso3)
        if p and g:
            if p.get("pillars"):
                diffs = [f"{k} {a} vs {g['pillars'][k]}" for k, a in zip(order, p["pillars"]) if abs(a - g["pillars"][k]) > 0.011]
                notes.append(("Perfil PDF del informe (pág. %d) coincide con Data360." % (p["page"] + 1)) if not diffs else
                             ("Perfil PDF del informe (pág. %d) difiere de Data360: %s." % (p["page"] + 1, "; ".join(diffs))))
            if p.get("note"):
                notes.append(p["note"])
        if not g:
            notes.append("ITU GCI 2024 no evalúa a este país/territorio (no es Estado miembro de la UIT).")
        if not n:
            notes.append("No figura en el ranking público NCSI.")
        nm = names.get(iso3) or {}
        out[iso3] = {
            "name": nm.get("name_es") or (n or {}).get("name") or (g or {}).get("name") or iso3,
            "name_en": (n or {}).get("name") or nm.get("name") or (g or {}).get("name"),
            "ncsi": n["score"] if n else None, "ncsi_rank": n["rank"] if n else None,
            "ncsi_cats": d["categories"] if d else None, "ncsi_version": d.get("version") if d else None,
            "gci": g["overall"] if g else None, "gci_tier": g["tier"] if g else None,
            "gci_pillars": g["pillars"] if g else None, "gci_sub": g["sub"] if g else None,
            "point": small.get(iso3) and {"lat": small[iso3]["lat"], "lng": small[iso3]["lng"]},
            "notes": notes,
        }
    save("rankings.json", {
        "generated": now(),
        "sources": {
            "ncsi": {"url": NCSI_URL, "retrieved": ncsi["retrieved"], "detail_retrieved": det.get("retrieved"),
                     "publisher": "e-Governance Academy (Estonia)"},
            "gci": {"url": gci["source"], "retrieved": gci["retrieved"], "report": "https://www.itu.int/dms_pub/itu-d/opb/hdb/D-HDB-GCI.01-2024-PDF-E.pdf",
                    "publisher": "ITU, Global Cybersecurity Index 2024 (5.ª ed.), vía Banco Mundial Data360 (ITU_GCI)"},
        },
        "countries": out,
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
    ap.add_argument("--only", choices=["ncsi", "ncsi-detail", "gci", "kev", "cloudflare", "merge"])
    ap.add_argument("--geo")
    ap.add_argument("--fail-on-reject", action="store_true", help="código de salida 1 si alguna fuente fue rechazada")
    a = ap.parse_args()
    if a.geo:
        build_geo(a.geo); sys.exit()
    steps = {"ncsi": update_ncsi, "ncsi-detail": update_ncsi_detail, "gci": update_gci, "kev": update_kev, "cloudflare": update_cloudflare, "merge": merge}
    for k, fn in steps.items():
        if k == "ncsi-detail" and a.only != k:
            continue  # ~162 descargas (7 min): solo con --only ncsi-detail
        if a.only in (None, k) or (a.only in ("ncsi", "gci", "ncsi-detail") and k == "merge"):
            try:
                fn()
            except Exception as e:  # noqa: BLE001  error de red o formato: no sobrescribir
                reject({"ncsi": "ncsi.json", "ncsi-detail": "ncsi_detail.json", "gci": "gci2024.json", "kev": "kev.json",
                        "cloudflare": "cloudflare-*.json", "merge": "rankings.json"}[k], f"{type(e).__name__}: {e}")
    print("resumen:", json.dumps(STATUS, ensure_ascii=False))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("### Resultado de actualización\n\n" + "\n".join(f"- {k}: {v}" for k, v in STATUS.items()) + "\n")
    if a.fail_on_reject and "rechazado" in STATUS.values():
        sys.exit(1)
