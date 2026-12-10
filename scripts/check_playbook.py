#!/usr/bin/env python3
"""Valida data/playbook.json contra data/capabilities.json.

- Cada capacidad (rob, ada, con, ant, carbono, silicio) tiene significado ES/EN y exactamente 3 recomendaciones ES/EN.
- Cada referencia «NCSI x.y» existe en ncsi_indicators y pertenece a una categoría NCSI asignada a esa capacidad.
- Cada referencia «GCI XX» es un subindicador GCI asignado a esa capacidad.
- Ninguna recomendación contiene cifras con «%» (sin estadísticas inventadas).
Uso: python3 scripts/check_playbook.py
"""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
pb = json.loads((ROOT / "data/playbook.json").read_text(encoding="utf-8"))
cap = json.loads((ROOT / "data/capabilities.json").read_text(encoding="utf-8"))
defs = {d["id"]: d for d in cap["capabilities"] + cap["lenses"]}
pref = pb["ncsi_category_prefix"]
bad = []
for k in ["rob", "ada", "con", "ant", "carbono", "silicio"]:
    c = pb["capabilities"].get(k)
    if not c: bad.append(f"{k}: falta"); continue
    if not (c["meaning"].get("es") and c["meaning"].get("en")): bad.append(f"{k}: significado ES/EN")
    if len(c["recommendations"]) != 3: bad.append(f"{k}: {len(c['recommendations'])} recomendaciones (deben ser 3)")
    allowed_cats = {pref[x] for x in defs[k]["ncsi"]}
    for i, r in enumerate(c["recommendations"], 1):
        if not (r.get("es") and r.get("en")): bad.append(f"{k}#{i}: texto ES/EN")
        if re.search(r"\d\s*%", r.get("es", "") + r.get("en", "")): bad.append(f"{k}#{i}: contiene porcentajes")
        if not r.get("refs"): bad.append(f"{k}#{i}: sin referencias")
        for ref in r["refs"]:
            src, code = ref.split(" ", 1)
            if src == "NCSI":
                if code not in pb["ncsi_indicators"]: bad.append(f"{k}#{i}: {ref} no existe")
                elif code.split(".")[0] not in allowed_cats: bad.append(f"{k}#{i}: {ref} no está asignado a {k}")
            elif src == "GCI":
                if code not in defs[k]["gci"]: bad.append(f"{k}#{i}: {ref} no está asignado a {k}")
            else: bad.append(f"{k}#{i}: fuente desconocida {ref}")
if bad:
    print("\n".join(bad)); sys.exit(1)
print("playbook.json válido: 6 capacidades × 3 recomendaciones; referencias coherentes con capabilities.json")
