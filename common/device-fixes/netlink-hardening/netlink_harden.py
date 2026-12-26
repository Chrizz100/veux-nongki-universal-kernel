#!/usr/bin/env python3
# VEUX netlink hardening: hide MAC (RTM_GETLINK) + restrict neighbor dump
# (RTM_GETNEIGH) from non-CAP_NET_ADMIN callers. Line-based, asserted.
import sys, pathlib

root = pathlib.Path(sys.argv[1])
rt = root / "net/core/rtnetlink.c"
ng = root / "net/core/neighbour.c"

def die(msg):
    print("NETLINK-HARDEN FEHLER: " + msg); sys.exit(1)

# ---------- rtnetlink.c ----------
s = rt.read_text()

# 1) signature: add hide_addr param
anc = "int tgt_netnsid, gfp_t gfp)"
if s.count(anc) != 1: die("Signatur-Anker %dx (erwartet 1)" % s.count(anc))
s = s.replace(anc, "int tgt_netnsid, gfp_t gfp, bool hide_addr)")

lines = s.split("\n")

# 2) MAC/broadcast block: gate on !hide_addr
hits = [i for i,l in enumerate(lines)
        if l.strip() == "if (dev->addr_len) {"
        and i+1 < len(lines) and "nla_put(skb, IFLA_ADDRESS" in lines[i+1]]
if len(hits) != 1: die("MAC-Block %dx (erwartet 1)" % len(hits))
i = hits[0]
lines[i] = lines[i].replace("if (dev->addr_len) {",
                            "if (dev->addr_len && !hide_addr) {")

def add_last_arg(lines, first_anchor, newarg):
    starts = [i for i,l in enumerate(lines) if first_anchor in l]
    if len(starts) != 1:
        die("Call-Anker %r %dx (erwartet 1)" % (first_anchor, len(starts)))
    i = starts[0]
    j = i
    while j < len(lines) and not lines[j].rstrip().endswith(");"):
        j += 1
    if j >= len(lines): die("Call-Ende nicht gefunden fuer %r" % first_anchor)
    term = lines[j]
    indent = term[:len(term) - len(term.lstrip())]
    # strip trailing ");" -> trailing ","
    base = term.rstrip()
    if not base.endswith(");"): die("unerwartetes Call-Ende: %r" % term)
    base = base[:-2] + ","            # drop ");" , add ","
    lines[j] = base
    lines.insert(j+1, indent + newarg + ");")

# 3) dump path -> request creds via cb->skb
add_last_arg(lines, "rtnl_fill_ifinfo(skb, dev, net,",
             "!netlink_capable(cb->skb, CAP_NET_ADMIN)")
# 4) single GET -> request creds via skb
add_last_arg(lines, "rtnl_fill_ifinfo(nskb, dev, net,",
             "!netlink_capable(skb, CAP_NET_ADMIN)")
# 5) kernel notification -> never hide
add_last_arg(lines, "rtnl_fill_ifinfo(skb, dev, dev_net(dev),",
             "false")

rt.write_text("\n".join(lines))

# ---------- neighbour.c ----------
s = ng.read_text()
inc = "#include <net/netlink.h>"
if s.count(inc) != 1: die("neighbour include-Anker %dx (erwartet 1)" % s.count(inc))
addincs = "#include <net/netlink.h>\n#include <linux/netlink.h>\n#include <linux/capability.h>"
if "#include <linux/netlink.h>" not in s:
    s = s.replace(inc, addincs, 1)

lines = s.split("\n")
fam = "family = ((struct rtgenmsg *)nlmsg_data(nlh))->rtgen_family;"
# find the family line in neigh_dump_info: preceded (ignoring blanks) by "int err;"
cand = []
for i,l in enumerate(lines):
    if fam in l:
        k = i-1
        while k >= 0 and lines[k].strip() == "":
            k -= 1
        if k >= 0 and lines[k].strip() == "int err;":
            cand.append(i)
if len(cand) != 1: die("neigh_dump_info family-Anker %dx (erwartet 1)" % len(cand))
i = cand[0]
gate = ["\tif (!netlink_capable(cb->skb, CAP_NET_ADMIN))",
        "\t\treturn skb->len;", ""]
lines[i:i] = gate
ng.write_text("\n".join(lines))

print("NETLINK-HARDEN OK: rtnetlink.c (5) + neighbour.c (2) angewandt")
