import * as React from "react";
import type { ReactFlowInstance } from "@xyflow/react";

/**
 * Calibrates native trackpad & mouse-wheel gestures for ReactFlow canvases on Windows & macOS:
 * - 2-finger swipe (ctrlKey === false): delegated to ReactFlow `panOnScroll` (Free 2D panning).
 * - 2-finger pinch (ctrlKey === true, small deltaY) & Ctrl+Wheel (discrete wheel notch):
 *   intercepted in capture phase to prevent browser page zoom and deliver smooth cursor-anchored
 *   zooming on Windows Precision Touchpad (where @xyflow/system skips its 10x macOS pinch factor).
 */
export function useTrackpadPinchZoom(
  containerRef: React.RefObject<HTMLElement | null>,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  rfRef: React.MutableRefObject<ReactFlowInstance<any, any>>,
  opts: { minZoom?: number; maxZoom?: number; ready?: boolean } = {},
) {
  const minZoom = opts.minZoom ?? 0.08;
  const maxZoom = opts.maxZoom ?? 2.5;
  const ready = opts.ready ?? true;

  React.useEffect(() => {
    if (!ready) return;
    const el = containerRef.current;
    if (!el) return;

    const onWheel = (e: WheelEvent) => {
      // Only handle pinch-to-zoom & Ctrl+Wheel here; plain 2-finger swipe falls through to ReactFlow panOnScroll!
      if (!e.ctrlKey) return;
      const target = e.target as HTMLElement | null;
      if (target?.closest(".react-flow__minimap")) return;

      e.preventDefault();
      e.stopPropagation();

      const rf = rfRef.current;
      if (!rf) return;

      const rect = el.getBoundingClientRect();
      const cx = e.clientX - rect.left;
      const cy = e.clientY - rect.top;
      const { x, y, zoom } = rf.getViewport();

      // Differentiate continuous trackpad pinch (small / fractional deltaY) vs discrete Ctrl+mouse-wheel notches
      const absY = Math.abs(e.deltaY);
      const isTrackpadPinch = e.deltaMode === 0 && (absY < 45 || !Number.isInteger(e.deltaY));
      const exponent = isTrackpadPinch
        ? Math.max(-0.35, Math.min(0.35, -e.deltaY * 0.012))
        : Math.max(-0.45, Math.min(0.45, -(e.deltaMode === 1 ? e.deltaY * 33 : e.deltaY) * 0.0022));

      const scale = Math.exp(exponent);
      const nextZoom = Math.min(maxZoom, Math.max(minZoom, zoom * scale));
      if (Math.abs(nextZoom - zoom) < 1e-5) return;

      const ratio = nextZoom / zoom;
      const nextX = cx - (cx - x) * ratio;
      const nextY = cy - (cy - y) * ratio;

      void rf.setViewport({ x: nextX, y: nextY, zoom: nextZoom }, { duration: 0 });
    };

    el.addEventListener("wheel", onWheel, { capture: true, passive: false });
    return () => {
      el.removeEventListener("wheel", onWheel, { capture: true });
    };
  }, [containerRef, rfRef, minZoom, maxZoom, ready]);
}
