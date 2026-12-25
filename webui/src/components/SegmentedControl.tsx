// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent
} from 'react';

export interface SegmentedOption {
  value: string;
  label: string;
  disabled?: boolean;
}

interface SegmentedControlProps {
  options: SegmentedOption[];
  value: string;
  onChange: (value: string) => void;
  ariaLabel?: string;
}

interface Axis {
  val: number;
  vel: number;
  target: number;
}

interface OptionMetric {
  idx: number;
  value: string;
  left: number;
  width: number;
  center: number;
}

function rubber(offset: number, limit: number): number {
  return (offset * limit) / (limit + Math.abs(offset));
}

function stepAxis(a: Axis, k: number, d: number, dt: number): boolean {
  const f = -k * (a.val - a.target) - d * a.vel;
  a.vel += f * dt;
  a.val += a.vel * dt;
  if (Math.abs(a.val - a.target) < 0.08 && Math.abs(a.vel) < 0.15) {
    a.val = a.target;
    a.vel = 0;
    return false;
  }
  return true;
}

export function SegmentedControl({ options, value, onChange, ariaLabel }: SegmentedControlProps) {
  const [previewValue, setPreviewValue] = useState<string | null>(null);
  const groupRef = useRef<HTMLDivElement>(null);
  const pillRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const initRef = useRef(false);
  const rafRef = useRef<number | null>(null);
  const lastTimeRef = useRef(0);
  const suppressClickRef = useRef(false);
  const dragRef = useRef<{
    active: boolean;
    dragging: boolean;
    id: number;
    startX: number;
    metrics: OptionMetric[];
    nearestValue: string;
  } | null>(null);
  const axesRef = useRef<{ x: Axis; w: Axis }>({
    x: { val: 0, vel: 0, target: 0 },
    w: { val: 0, vel: 0, target: 0 }
  });

  const applyPill = useCallback((visible: boolean) => {
    const pill = pillRef.current;
    if (!pill) return;
    if (!visible) {
      pill.style.opacity = '0';
      return;
    }
    const { x, w } = axesRef.current;
    pill.style.opacity = '1';
    pill.style.width = `${w.val.toFixed(2)}px`;
    pill.style.transform = `translate3d(${x.val.toFixed(2)}px, 0, 0)`;
  }, []);

  const kick = useCallback(() => {
    if (rafRef.current !== null) return;
    lastTimeRef.current = performance.now();

    const tick = (now: number) => {
      const dt = Math.min(0.032, Math.max(0.001, (now - lastTimeRef.current) / 1000));
      lastTimeRef.current = now;
      const s = axesRef.current;
      let active = false;
      active = stepAxis(s.x, 380, 28, dt) || active;
      active = stepAxis(s.w, 380, 28, dt) || active;
      applyPill(true);
      if (active) {
        rafRef.current = requestAnimationFrame(tick);
      } else {
        rafRef.current = null;
      }
    };

    rafRef.current = requestAnimationFrame(tick);
  }, [applyPill]);

  const springToOption = useCallback((val: string, instant: boolean) => {
    const idx = options.findIndex((o) => o.value === val);
    const btn = idx >= 0 ? btnRefs.current[idx] : null;
    if (!btn || btn.offsetWidth <= 0) {
      applyPill(false);
      return;
    }
    const x = btn.offsetLeft;
    const w = btn.offsetWidth;
    const s = axesRef.current;
    const reduced = Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
    if (instant || !initRef.current || reduced) {
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      s.x.val = s.x.target = x;
      s.x.vel = 0;
      s.w.val = s.w.target = w;
      s.w.vel = 0;
      initRef.current = true;
      applyPill(true);
      return;
    }
    s.x.target = x;
    s.w.target = w;
    kick();
  }, [options, applyPill, kick]);

  const labelsKey = options.map((o) => o.label).join('|');

  useEffect(() => {
    springToOption(value, false);
  }, [value, labelsKey, springToOption]);

  useEffect(() => {
    const group = groupRef.current;
    if (!group || typeof ResizeObserver === 'undefined') return;
    const obs = new ResizeObserver(() => {
      if (!dragRef.current?.dragging) {
        springToOption(value, true);
      }
    });
    obs.observe(group);
    return () => obs.disconnect();
  }, [value, springToOption]);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, []);

  const handlePointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 && e.pointerType === 'mouse') return;
    const metrics: OptionMetric[] = [];
    for (let i = 0; i < options.length; i++) {
      if (options[i].disabled) continue;
      const btn = btnRefs.current[i];
      if (!btn || btn.offsetWidth <= 0) continue;
      metrics.push({
        idx: i,
        value: options[i].value,
        left: btn.offsetLeft,
        width: btn.offsetWidth,
        center: btn.offsetLeft + btn.offsetWidth / 2
      });
    }
    if (metrics.length < 2) return;
    suppressClickRef.current = false;
    dragRef.current = {
      active: true,
      dragging: false,
      id: e.pointerId,
      startX: e.clientX,
      metrics,
      nearestValue: value
    };
  };

  const handlePointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const g = dragRef.current;
    if (!g || !g.active || g.id !== e.pointerId) return;
    if (!g.dragging) {
      if (Math.abs(e.clientX - g.startX) < 5) return;
      g.dragging = true;
      suppressClickRef.current = true;
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      groupRef.current?.classList.add('dragging');
      try {
        e.currentTarget.setPointerCapture(e.pointerId);
      } catch {
      }
    }

    const group = groupRef.current;
    if (!group) return;
    const rect = group.getBoundingClientRect();
    const relX = e.clientX - rect.left;
    const m = g.metrics;
    const first = m[0];
    const last = m[m.length - 1];

    let x = first.left;
    let w = first.width;
    if (relX <= first.center) {
      x = first.left + rubber((relX - first.center) * 0.35, 3);
      w = first.width;
    } else if (relX >= last.center) {
      x = last.left + rubber((relX - last.center) * 0.35, 3);
      w = last.width;
    } else {
      for (let i = 0; i < m.length - 1; i++) {
        const a = m[i];
        const b = m[i + 1];
        if (relX >= a.center && relX <= b.center) {
          const t = (relX - a.center) / Math.max(1, b.center - a.center);
          x = a.left + (b.left - a.left) * t;
          w = a.width + (b.width - a.width) * t;
          break;
        }
      }
    }

    const s = axesRef.current;
    s.x.val = x;
    s.x.target = x;
    s.x.vel = 0;
    s.w.val = w;
    s.w.target = w;
    s.w.vel = 0;
    applyPill(true);

    const pillCenter = x + w / 2;
    let best = m[0];
    let bestDist = Math.abs(pillCenter - best.center);
    for (let i = 1; i < m.length; i++) {
      const dist = Math.abs(pillCenter - m[i].center);
      if (dist < bestDist) {
        best = m[i];
        bestDist = dist;
      }
    }
    if (best.value !== g.nearestValue) {
      g.nearestValue = best.value;
      setPreviewValue(best.value);
    }
  };

  const handlePointerEnd = (e: ReactPointerEvent<HTMLDivElement>) => {
    const g = dragRef.current;
    if (!g || g.id !== e.pointerId) return;
    const wasDragging = g.dragging;
    const targetVal = g.nearestValue;
    dragRef.current = null;
    if (!wasDragging) return;
    groupRef.current?.classList.remove('dragging');
    setPreviewValue(null);
    springToOption(targetVal, false);
    if (targetVal !== value) {
      onChange(targetVal);
    }
  };

  const handleClickCapture = (e: ReactMouseEvent<HTMLDivElement>) => {
    if (suppressClickRef.current) {
      suppressClickRef.current = false;
      e.preventDefault();
      e.stopPropagation();
    }
  };

  const displayValue = previewValue ?? value;

  return (
    <div
      ref={groupRef}
      className="seg-group"
      role="radiogroup"
      aria-label={ariaLabel}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={handlePointerEnd}
      onPointerCancel={handlePointerEnd}
      onClickCapture={handleClickCapture}
    >
      <div ref={pillRef} className="seg-pill" aria-hidden="true" />
      {options.map((opt, idx) => {
        const isHighlighted = opt.value === displayValue;
        return (
          <button
            type="button"
            role="radio"
            aria-checked={opt.value === value}
            key={opt.value}
            ref={(el) => { btnRefs.current[idx] = el; }}
            className={`seg-btn ${isHighlighted ? 'active' : ''}`}
            disabled={opt.disabled}
            onClick={() => {
              if (!opt.disabled && opt.value !== value) {
                onChange(opt.value);
              }
            }}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
