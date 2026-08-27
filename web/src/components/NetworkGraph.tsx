"use client";

import { useEffect, useRef } from "react";
import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import fcose from "cytoscape-fcose";
import { BAND_META } from "@/lib/format";
import type { NetworkResult } from "@/lib/types";

let registered = false;

/** Cross-modal graph.
 *
 * The three edge types are styled distinctly because that distinction is the
 * entire point of the fused graph: a money edge says value moved, an
 * infrastructure edge says two accounts were operated from the same device or
 * address, and only the second can connect accounts that deliberately never
 * transact with each other.
 */
export default function NetworkGraph({
  data,
  onSelect,
  height = 560,
}: {
  data: NetworkResult;
  onSelect?: (id: string) => void;
  height?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);

  useEffect(() => {
    if (!registered) {
      cytoscape.use(fcose);
      registered = true;
    }
  }, []);

  useEffect(() => {
    if (!box.current) return;

    const elements: ElementDefinition[] = [
      ...data.nodes.map((n) => ({
        data: {
          id: n.id,
          label: n.id,
          via: n.via,
          priority: n.priority ?? 0,
          band: n.band ?? "LOW",
          color:
            n.via === "SEED"
              ? "#e6edf3"
              : n.band
                ? BAND_META[n.band].color
                : "#5c6b7a",
          size: n.via === "SEED" ? 30 : 14 + Math.min(22, (n.priority ?? 0) / 4),
        },
      })),
      ...data.edges.map((e, i) => ({
        data: {
          id: `e${i}`,
          source: e.source,
          target: e.target,
          type: e.type,
        },
      })),
    ];

    const instance = cytoscape({
      container: box.current,
      elements,
      wheelSensitivity: 0.25,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            width: "data(size)",
            height: "data(size)",
            label: "data(label)",
            "font-size": 9,
            "font-family": "var(--font-mono), monospace",
            color: "#8b98a5",
            "text-valign": "top",
            "text-margin-y": -3,
            "min-zoomed-font-size": 8,
            "border-width": 0,
          },
        },
        {
          selector: 'node[via = "SEED"]',
          style: {
            "border-width": 3,
            "border-color": "#4a9eff",
            color: "#e6edf3",
            "font-size": 11,
          },
        },
        {
          // Infrastructure-only discoveries are ringed: these are the accounts
          // the financial graph structurally cannot reach.
          selector: 'node[via = "INFRASTRUCTURE"]',
          style: { "border-width": 2.5, "border-color": "#ff8c42" },
        },
        {
          selector: "edge",
          style: {
            width: 1.4,
            "curve-style": "bezier",
            opacity: 0.75,
            "target-arrow-shape": "none",
          },
        },
        {
          selector: 'edge[type = "MONEY"]',
          style: {
            "line-color": "#4a9eff",
            "target-arrow-color": "#4a9eff",
            "target-arrow-shape": "triangle",
            "arrow-scale": 0.7,
          },
        },
        {
          selector: 'edge[type = "DEVICE"]',
          style: {
            "line-color": "#ff8c42",
            "line-style": "dashed",
            width: 1.8,
          },
        },
        {
          selector: 'edge[type = "IP"]',
          style: { "line-color": "#b57edc", "line-style": "dotted" },
        },
        {
          selector: "node:selected",
          style: { "border-width": 3, "border-color": "#e6edf3" },
        },
      ],
      layout: {
        name: "fcose",
        animate: false,
        randomize: true,
        nodeRepulsion: 9000,
        idealEdgeLength: 90,
        nodeSeparation: 90,
        padding: 40,
      } as cytoscape.LayoutOptions,
    });

    if (onSelect) {
      instance.on("tap", "node", (evt) => onSelect(evt.target.id()));
    }
    cy.current = instance;
    return () => {
      instance.destroy();
      cy.current = null;
    };
  }, [data, onSelect]);

  return (
    <div className="relative">
      <div
        ref={box}
        style={{ height }}
        className="w-full rounded-md bg-[var(--color-bg)]"
      />
      <div className="absolute right-2 top-2 flex gap-1.5">
        <button
          onClick={() => cy.current?.fit(undefined, 40)}
          className="cursor-pointer rounded border border-[var(--color-line)] bg-[var(--color-panel)] px-2 py-1 text-[11px] text-[var(--color-muted)] hover:text-[var(--color-ink)]"
        >
          Fit
        </button>
        <button
          onClick={() =>
            cy.current
              ?.layout({
                name: "fcose",
                animate: true,
                randomize: true,
                nodeRepulsion: 9000,
                idealEdgeLength: 90,
              } as cytoscape.LayoutOptions)
              .run()
          }
          className="cursor-pointer rounded border border-[var(--color-line)] bg-[var(--color-panel)] px-2 py-1 text-[11px] text-[var(--color-muted)] hover:text-[var(--color-ink)]"
        >
          Relayout
        </button>
      </div>
    </div>
  );
}

export function GraphLegend() {
  return (
    <div className="mt-3 flex flex-wrap gap-4 text-xs text-[var(--color-muted)]">
      <span className="flex items-center gap-1.5">
        <svg width="20" height="2" aria-hidden>
          <line x1="0" y1="1" x2="20" y2="1" stroke="#4a9eff" strokeWidth="2" />
        </svg>
        money flow
      </span>
      <span className="flex items-center gap-1.5">
        <svg width="20" height="2" aria-hidden>
          <line
            x1="0"
            y1="1"
            x2="20"
            y2="1"
            stroke="#ff8c42"
            strokeWidth="2"
            strokeDasharray="5 3"
          />
        </svg>
        shared device
      </span>
      <span className="flex items-center gap-1.5">
        <svg width="20" height="2" aria-hidden>
          <line
            x1="0"
            y1="1"
            x2="20"
            y2="1"
            stroke="#b57edc"
            strokeWidth="2"
            strokeDasharray="2 3"
          />
        </svg>
        shared address
      </span>
      <span>◯ orange ring = reached only via infrastructure</span>
      <span>size = priority</span>
    </div>
  );
}
