import sys, json
rsp, out = sys.argv[1], sys.argv[2]
blocks = [b for b in open(rsp).read().split("\n\n") if "sm =" in b]
vs = []
for b in blocks:
    d = {}
    for line in b.splitlines():
        if " = " in line:
            k, v = line.split(" = ", 1); d[k.strip()] = v.strip()
    vs.append({"pk": "0x" + d["pk"], "sm": "0x" + d["sm"], "mlen": int(d["mlen"]), "msg": "0x" + d["msg"]})
json.dump({"v": vs}, open(out, "w"))
print(len(vs), "vectors")
