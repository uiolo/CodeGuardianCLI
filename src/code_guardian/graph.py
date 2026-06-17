from pathlib import Path
from typing import Any

import graphviz


def build_graph(name: str, packages: list[dict[str, Any]], vulnerabilities: list[dict[str, Any]], output_dir: Path) -> str:
    critical_pkgs = {v["package"] for v in vulnerabilities if v.get("severity") == "CRITICAL"}
    vulnerable_pkgs = {v["package"] for v in vulnerabilities}

    dot = graphviz.Digraph(name=name, format="svg")
    dot.attr(rankdir="LR", bgcolor="white")
    dot.attr("node", shape="box", style="filled", fillcolor="lightblue")

    pkg_by_name = {p["name"]: p for p in packages}
    pkg_by_id = {p["id"]: p for p in packages}
    has_edges = any(p["depends_on"] for p in packages)

    if has_edges:
        # Find packages that depend directly on a vulnerable package
        vuln_ids = {p["id"] for p in packages if p["name"] in vulnerable_pkgs}
        parent_ids = {
            pkg["id"]
            for pkg in packages
            for dep_id in pkg["depends_on"]
            if dep_id in vuln_ids
        }
        relevant_ids = vuln_ids | parent_ids

        added_nodes: set[str] = set()

        def add_node(node_id: str) -> None:
            if node_id in added_nodes:
                return
            pkg = pkg_by_id.get(node_id)
            label = pkg["name"] if pkg else node_id.split("@")[0]
            color = "red" if label in critical_pkgs else "orange" if label in vulnerable_pkgs else "lightblue"
            dot.node(node_id, label=label, fillcolor=color)
            added_nodes.add(node_id)

        for pkg in packages:
            if pkg["id"] not in relevant_ids:
                continue
            add_node(pkg["id"])
            for dep_id in pkg["depends_on"]:
                if dep_id in relevant_ids:
                    add_node(dep_id)
                    dot.edge(pkg["id"], dep_id)
    else:
        for vuln in vulnerabilities:
            pkg_name = vuln["package"]
            sev = vuln.get("severity", "UNKNOWN")
            color = "red" if sev == "CRITICAL" else "orange" if sev == "HIGH" else "lightyellow"
            dot.node(pkg_name, label=f"{pkg_name}\n{sev}", fillcolor=color)

    dot.render(filename=name, directory=str(output_dir), cleanup=True)
    return f"{name}.svg"
