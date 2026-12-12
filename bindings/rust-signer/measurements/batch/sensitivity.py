"""Secondary order and aggregation sensitivity. Keep separate from the primary rule."""
from pathlib import Path
from statistics import median, geometric_mean
import csv

with Path(__file__).with_name("recorded").joinpath("raw.csv").open() as stream:
    rows = [{k:int(v) for k,v in row.items()} for row in csv.DictReader(stream)]
assert len(rows) == 150
arms = [[r for r in rows if r["arm"] == a] for a in range(5)]
print("base,candidate,order,n,wins,median_gain_pct,geometric_gain_pct,aggregate_gain_pct")
for a,b in [(0,1),(2,1),(3,0),(4,1)]:
    pairs = list(zip(arms[a],arms[b],strict=True))
    assert len(pairs) == 30 and all(x["seed"] == y["seed"] for x,y in pairs)
    for tag,part in [("pooled",pairs), ("after",[(x,y) for x,y in pairs if y["order"] > x["order"]]),
                     ("before",[(x,y) for x,y in pairs if y["order"] < x["order"]])]:
        assert len(part) == (30 if tag == "pooled" else 15)
        ratios = [x["wall_ns"]/y["wall_ns"] for x,y in part]
        total = sum(x["wall_ns"] for x,y in part) / sum(y["wall_ns"] for x,y in part)
        gains = [round(100*(value-1),3) for value in (median(ratios), geometric_mean(ratios),total)]
        print(a,b,tag,len(part),sum(x>1 for x in ratios),*gains,sep=",")
