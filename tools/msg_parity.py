#!/usr/bin/env python3
"""Builds the Android app's own MsgCheck (from a checkout of horus-mobile) as a plain Kotlin program, so CI can run it
on the same labelled rows as the Windows port and require the same verdict, kinds and link for every row.

usage: msg_parity.py <horus-mobile checkout> <out dir>
Writes <out dir>/*.kt: MsgCheck.kt unchanged, and the parts of UrlCheck.kt it calls (brand domains, wellKnown,
extract, under, isOfficial) copied verbatim; L and Signal are stubs (the text is not compared, only the judgement).
"""
import os
import sys

mobile, out = sys.argv[1], sys.argv[2]
src_dir = os.path.join(mobile, "app/src/main/java/com/horusict/shield")
os.makedirs(out, exist_ok=True)
with open(os.path.join(src_dir, "MsgCheck.kt"), encoding="utf-8") as f:
    msg = f.read()
with open(os.path.join(src_dir, "UrlCheck.kt"), encoding="utf-8") as f:
    url = f.read()


def cut(start, end, frm=0):
    i = url.index(start, frm)
    return url[i:url.index(end, i)]


parts = [
    cut("    private class Brand", "    private val shorteners"),
    cut("    private val wellKnown", "    /**"),
    cut("    private val officialDomains", "    /** Pages on these hosts"),
    cut("    fun extract(text: String)", "    private fun registrable"),
    cut("    private fun under(", "    // ---- look-alike"),
]
parts[2] = parts[2].replace("    /** True for an official", "    // True for an official")
with open(os.path.join(out, "MsgCheck.kt"), "w", encoding="utf-8") as f:
    f.write(msg)
with open(os.path.join(out, "UrlCheck.kt"), "w", encoding="utf-8") as f:
    f.write("package com.horusict.shield\nobject UrlCheck {\n" + "".join(parts) + "}\n")
with open(os.path.join(out, "Stub.kt"), "w", encoding="utf-8") as f:
    f.write("""package com.horusict.shield
data class Signal(val level: String, val text: String)
object L { fun t(msa: String, eg: String, en: String) = en; fun t(a: String, e: String) = e }
""")
with open(os.path.join(out, "Dump.kt"), "w", encoding="utf-8") as f:
    f.write("""package com.horusict.shield
import java.io.File
fun main(args: Array<String>) {
    for (f in args) for (line in File(f).readLines(Charsets.UTF_8)) {
        if (line.isBlank() || line.startsWith("#")) continue
        val c = line.split('\\t')
        val r = MsgCheck.check(if (f.contains("aslc")) c[4] else c[2])
        println(c[0] + "\\t" + r.verdict + "\\t" + r.kinds.joinToString(",") + "\\t" + (r.link ?: ""))
    }
}
""")
print("wrote", sorted(os.listdir(out)))
