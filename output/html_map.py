from analysis.baseline import load_baseline

def generate_html_map(results):
    import json, os
    from datetime import datetime

    nodes_data = []
    baseline = load_baseline()         
    baseline_before = load_baseline()    

    now = datetime.now()
    date_folder = now.strftime("%d-%m-%Y")
    time_stamp = now.strftime("%H-%M-%S")
    os.makedirs(f"scans/{date_folder}", exist_ok=True)

    for r in results:
        r["is_new"] = r["mac"] not in baseline_before
        # update_baseline(r) 
        last_seen_iso = baseline.get(r["mac"], {}).get("last_seen")
        last_seen = datetime.fromisoformat(last_seen_iso).strftime("%H:%M:%S") if last_seen_iso else now.strftime("%H:%M:%S")
        r["last_seen"] = last_seen
        label_text = f"{r['device']}\\n({r['last_seen']})"

        def device_color(device, risk, vendor, is_new):
            if "HIGH" in risk: return "#ff2e2e"
            if is_new: return "#ff7b00"
            v, d = vendor.lower(), device.lower()
            if any(x in v for x in ["apple","iphone","mac","ipad"]): return "#00c8ff"
            if any(x in d for x in ["printer","canon","zebra","xerox"]): return "#ffaa00"
            if any(x in d for x in ["router","network","cisco","tp-link","ubiquiti"]): return "#b26bff"
            if any(x in v for x in ["synology","qnap","nas"]): return "#ff66cc"
            if "raspberry pi" in v: return "#00ffea"
            if any(x in v for x in ["d-link","tp-link"]): return "#ffcc00"
            if "hikvision" in v: return "#ff4444"
            return "#00ff9f"

        nodes_data.append({
            "id": r["ip"],
            "label": label_text,
            "title": json.dumps({
                "IP": r["ip"],
                "MAC": r["mac"],
                "Vendor": r["vendor"],
                "Hostname": r["hostname"],
                "OS": r["os"],
                "Ports": r["ports"] if r["ports"] else "none",
                "Risk": r["risk"],
                "Vendor Risk": r["vendor_risk"],
                "Last Seen": r["last_seen"]
            }),
            "color": device_color(r["device"], r["risk"], r["vendor"], r["is_new"])
        })

    with open(f"scans/{date_folder}/scan_{time_stamp}.json", "w") as f:
        json.dump(nodes_data, f, indent=2)

    with open("network_data.json", "w") as f:
        json.dump(nodes_data, f, indent=2)

    html = f"""
<html>
<head>
<meta charset="UTF-8">
<script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
<style>
body {{ background:#0a0a0a; color:#0f0; font-family:monospace; margin:0; padding:0; }}
#network {{ width:100%; height:90vh; border:1px solid #0f0; border-radius:8px; margin-top:10px; }}
#legend {{ padding:8px;font-size:14px; }}
.legend-item {{ display:inline-block; margin-right:15px; }}
.legend-dot {{ display:inline-block; width:15px; height:15px; border-radius:50%; margin-right:5px; vertical-align:middle; }}
.modal {{ display:none; position:fixed; z-index:10; left:0; top:0; width:100%; height:100%; overflow:auto; background-color:rgba(0,0,0,0.85); }}
.modal-content {{ background-color:#111; margin:10% auto; padding:20px; border:1px solid #0f0; width:400px; color:#0f0; border-radius:8px; white-space: pre-wrap; }}
.close {{ color:#f00; float:right; font-size:28px; font-weight:bold; cursor:pointer; }}
</style>
</head>
<body>
<h2>🚀 MR.ROBOT NETWORK MAP</h2>
<div id="legend">
    <div class="legend-item"><span class="legend-dot" style="background:#00ff9f"></span> Generic Device</div>
    <div class="legend-item"><span class="legend-dot" style="background:#00c8ff"></span> Apple Device</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ffaa00"></span> Network Printer</div>
    <div class="legend-item"><span class="legend-dot" style="background:#b26bff"></span> Router / Network</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ff7b00"></span> New Device</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ff2e2e"></span> High Risk</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ff66cc"></span> NAS (Synology/QNAP)</div>
    <div class="legend-item"><span class="legend-dot" style="background:#00ffea"></span> Raspberry Pi</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ffcc00"></span> Router Vendor-specific</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ff4444"></span> High-risk Cameras (Hikvision)</div>
</div>
<div id="network"></div>
<div id="myModal" class="modal">
  <div class="modal-content">
    <span class="close">&times;</span>
    <pre id="modal-text"></pre>
  </div>
</div>
<script>
var nodes = new vis.DataSet({json.dumps(nodes_data)});
var edges = new vis.DataSet([]);
var lastDevices = {{}};
var lastPositions = {{}};

var container = document.getElementById('network');
var data = {{ nodes: nodes, edges: edges }};
var options = {{
    nodes: {{ shape:'dot', size:20 }},
    edges: {{ smooth:true }},
    physics: {{ enabled:true, stabilization:{{ iterations:200, updateInterval:25 }} }},
    interaction: {{ hover:true }}
}};
var network = new vis.Network(container, data, options);

var modal = document.getElementById("myModal");
var modalText = document.getElementById("modal-text");
var span = document.getElementsByClassName("close")[0];
span.onclick = function() {{ modal.style.display = "none"; }}
window.onclick = function(event) {{ if(event.target == modal) modal.style.display = "none"; }}

network.on("click", function(params) {{
    if(params.nodes.length === 0) return;
    const node = nodes.get(params.nodes[0]);
    const info = JSON.parse(node.title);
    function format(value){{
        if(value === null || value === undefined || value === "" || value === "none") return "—";
        if(Array.isArray(value)) return value.length ? value.join(", ") : "—";
        return value;
    }}
    let text = "";
    Object.entries(info).forEach(([k,v]) => {{
        text += k.padEnd(14) + ": " + format(v) + "\\n";
    }});
    modalText.textContent = text;
    modal.style.display = "block";
}});

function getColor(device,risk,is_new){{
    if(risk && risk.toUpperCase().includes("HIGH")) return "#ff2e2e";
    if(is_new) return "#ff7b00";
    let d = device.toLowerCase();
    if(d.includes("apple")) return "#00c8ff";
    if(d.includes("printer")) return "#ffaa00";
    if(d.includes("router") || d.includes("network")) return "#b26bff";
    return "#00ff9f";
}}

function updateMap(newData){{
    newData.forEach(d => {{
        d.color = getColor(d.device,d.risk,d.is_new);
        var existing = nodes.get(d.id);
        if(existing){{
            if(existing.label !== d.label || existing.color !== d.color){{
                if(lastPositions[d.id]){{ d.x=lastPositions[d.id].x; d.y=lastPositions[d.id].y; d.fixed={{x:true,y:true}}; }}
                nodes.update(d);
            }}
        }} else {{
            if(lastPositions[d.id]){{ d.x=lastPositions[d.id].x; d.y=lastPositions[d.id].y; d.fixed={{x:true,y:true}}; }}
            nodes.add(d);
        }}
        lastDevices[d.id] = d;
    }});

    Object.keys(lastDevices).forEach(id => {{
        if(!newData.find(d=>d.id===id)){{
            nodes.remove(id);
            delete lastDevices[id];
            delete lastPositions[id];
        }}
    }});

    nodes.forEach(n=>lastPositions[n.id]={{x:n.x,y:n.y}});
    nodes.forEach(n=>{{ n.fixed=false; nodes.update(n); }});
}}

function fetchData(){{
    fetch("network_data.json")
        .then(res=>res.json())
        .then(data=>updateMap(data))
        .catch(err=>console.log(err));
}}

fetchData();
setInterval(fetchData, 10*60*1000);
</script>
</body>
</html>
"""

    with open("network_map.html", "w") as f:
        f.write(html)
