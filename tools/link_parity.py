#!/usr/bin/env python3
"""Builds the Android app's own link check (UrlCheck.kt from a checkout of horus-mobile) as a plain Kotlin program,
so CI can run it, offline, on the same benchmark links and the same threat pack as the Windows port and require the
same verdict, domain and signal counts on every link.

usage: link_parity.py <horus-mobile checkout> <horus-intel.json> <out dir> [popular.bin]
Writes <out dir>/*.kt (UrlCheck.kt unchanged; Signal, L, UrlResult, IntelData, Bloom and the org.json class it names
as small stand-ins; the text is not compared, only the judgement) and <out dir>/intel.tsv: the pack's lists the link
check reads, extracted exactly as the phone's Intel.parseSubset reads them.
"""
import json
import os
import re
import sys

mobile, pack_path, out = sys.argv[1], sys.argv[2], sys.argv[3]
popular_bin = sys.argv[4] if len(sys.argv) > 4 else None
src = os.path.join(mobile, "app/src/main/java/com/horusict/shield")
os.makedirs(out, exist_ok=True)

with open(os.path.join(src, "UrlCheck.kt"), encoding="utf-8") as f:
    url = f.read()
with open(os.path.join(src, "Model.kt"), encoding="utf-8") as f:
    model = f.read()
m = re.search(r"data class UrlResult\(.*?\n\)", model, re.S)
if not m:
    sys.exit("UrlResult not found in Model.kt")

files = {
    "UrlCheck.kt": url,
    "Model.kt": "package com.horusict.shield\n" + m.group(0) + "\ndata class Signal(val level: String, val text: String)\n"
                "object L { fun t(msa: String, eg: String, en: String) = en; fun t(a: String, e: String) = e }\n",
    "Intel.kt": """package com.horusict.shield
// Bloom exactly as Intel.kt reads it (java.util.Base64 for android.util.Base64), and the IntelData fields UrlCheck reads
class Bloom(val m: Long, val k: Int, private val bits: ByteArray) {
    fun has(item: String): Boolean {
        if (m <= 0 || bits.isEmpty()) return false
        val h = java.security.MessageDigest.getInstance("SHA-256").digest(item.toByteArray(Charsets.UTF_8))
        val bb = java.nio.ByteBuffer.wrap(h)
        val a = java.lang.Long.remainderUnsigned(bb.getLong(0), m)
        val b = java.lang.Long.remainderUnsigned(bb.getLong(8), m)
        for (i in 0 until k) {
            val j = (a + i * b) % m
            if ((bits[(j ushr 3).toInt()].toInt() and (1 shl (j and 7).toInt())) == 0) return false
        }
        return true
    }
}
class IntelData(val c2Domains: Map<String, String>, val c2Ips: Map<String, String>, val malwareUrls: Set<String>,
                val phishing: Bloom?, val popular: Bloom?, val communityDomains: Set<String>)
""",
    "Json.kt": """package org.json
// only named by UrlCheck's domain-age lookup, which the offline check never calls
class JSONArray { fun length() = 0; fun optJSONObject(i: Int): JSONObject? = null }
class JSONObject(s: String) { fun optJSONArray(k: String): JSONArray? = null; fun optString(k: String) = "" }
""",
    "Dump.kt": """package com.horusict.shield
import java.io.File
fun main(args: Array<String>) {
    val doms = HashMap<String, String>(); val ips = HashMap<String, String>(); val urls = HashSet<String>(); val com = HashSet<String>()
    var phishing: Bloom? = null; var popular: Bloom? = null
    for (l in File(args[0]).readLines(Charsets.UTF_8)) {
        val c = l.split('\\t')
        when (c[0]) {
            "c2d" -> doms[c[1]] = c[2]
            "c2i" -> ips[c[1]] = c[2]
            "url" -> urls.add(c[1])
            "com" -> com.add(c[1])
            "phish" -> phishing = Bloom(c[1].toLong(), c[2].toInt(), java.util.Base64.getMimeDecoder().decode(c[3]))
            "pop" -> popular = Bloom(c[1].toLong(), c[2].toInt(), java.util.Base64.getMimeDecoder().decode(c[3]))
        }
    }
    val intel = IntelData(doms, ips, urls, phishing, popular, com)
    for (line in File(args[1]).readLines(Charsets.UTF_8)) {
        val r = line.split('\\t'); if (r.size < 5) continue
        val x = UrlCheck.check(r[4], intel, online = false)
        val lv = x.signals.groupingBy { it.level }.eachCount()
        val inList = x.domain.isNotEmpty() && intel.phishing?.has(x.domain) == true
        val top = x.signals.firstOrNull()?.text?.replace(Regex("[\\\\t\\\\n\\\\r]"), " ")?.take(160) ?: ""
        println(listOf(r[0], x.verdict, x.reach, x.domain, if (inList) "1" else "0", (lv["bad"] ?: 0).toString(), (lv["warn"] ?: 0).toString(),
            (lv["note"] ?: 0).toString(), "0", "", "0", top).joinToString("\\t"))
    }
}
""",
}
for name, text in files.items():
    with open(os.path.join(out, name), "w", encoding="utf-8") as f:
        f.write(text)

# the pack's lists, read as Intel.parseSubset reads them
with open(pack_path, encoding="utf-8") as f:
    p = json.load(f)
lines = []
c2 = p.get("c2") or {}
for x in c2.get("domains") or []:
    if isinstance(x, dict):
        lines.append(f"c2d\t{str(x.get('d', '')).lower()}\t{x.get('tag', 'malware')}")
for x in c2.get("ips") or []:
    if isinstance(x, dict):
        lines.append(f"c2i\t{x.get('ip', '')}\t{x.get('tag', 'malware')}")
for u in (p.get("malware") or {}).get("urls") or []:
    lines.append(f"url\t{str(u).lower()}")
for x in (p.get("community") or {}).get("domains") or []:
    d = str((x or {}).get("d", "")).lower()
    if "." in d:
        lines.append(f"com\t{d}")
popular_line = None
if popular_bin:
    # the phone's popularFrom: popular.bin replaces the inline list only if its SHA-256 and size match the pack
    import base64, hashlib
    meta = p.get("popularFile") or {}
    data = open(popular_bin, "rb").read()
    if hashlib.sha256(data).hexdigest() == meta.get("sha256") and meta.get("m", 0) % 8 == 0 and len(data) == meta.get("m", 0) // 8 and 1 <= meta.get("k", 0) <= 32:
        popular_line = f"pop\t{meta['m']}\t{meta['k']}\t{base64.b64encode(data).decode()}"
        print("popular.bin matches the pack, used")
    else:
        print("popular.bin does not match the pack, ignored")
for key, tag in (("phishing", "phish"), ("popular", "pop")):
    b = p.get(key)
    if tag == "pop" and popular_line:
        lines.append(popular_line)
    elif isinstance(b, dict) and "bits" in b:
        lines.append(f"{tag}\t{b['m']}\t{b['k']}\t{b['bits'].replace(chr(10), '')}")
with open(os.path.join(out, "intel.tsv"), "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("wrote", sorted(os.listdir(out)), f"{len(lines)} intel lines")
