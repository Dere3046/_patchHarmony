// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import { useCallback, useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react';
import { DEFAULT_SEED_COLOR, getLangStrings, PALETTE_PRESETS } from '../i18n';
import type { Lang, NavDockStyle } from '../types';
import { MduiDialog } from './MduiControls';
import { SegmentedControl } from './SegmentedControl';

interface PaletteDialogProps {
  open: boolean;
  lang: Lang;
  seedColor: string;
  navDock: NavDockStyle;
  onSelectColor: (hex: string) => void;
  onSelectNavDock: (dock: NavDockStyle) => void;
  onClose: () => void;
}

interface Axis {
  val: number;
  vel: number;
  target: number;
}

function makeAxis(val = 0): Axis {
  return { val, vel: 0, target: val };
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

function normalizeHex(input: string): string | null {
  const m = input.trim().match(/^#?([0-9a-fA-F]{6})$/);
  return m ? `#${m[1].toLowerCase()}` : null;
}

export function PaletteDialog({
  open,
  lang,
  seedColor,
  navDock,
  onSelectColor,
  onSelectNavDock,
  onClose
}: PaletteDialogProps) {
  const dict = getLangStrings(lang);
  const [hexDraft, setHexDraft] = useState(seedColor);

  const gridRef = useRef<HTMLDivElement>(null);
  const cursorRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const initRef = useRef(false);
  const rafRef = useRef<number | null>(null);
  const lastTimeRef = useRef(0);
  const axesRef = useRef({
    x: makeAxis(0),
    y: makeAxis(0),
    w: makeAxis(0),
    h: makeAxis(0),
    s: makeAxis(1),
    o: makeAxis(1)
  });

  const dragRef = useRef({
    active: false,
    captured: false,
    suppressClick: false,
    startX: 0,
    startY: 0,
    lastHex: seedColor.toLowerCase()
  });

  const normalizedSeed = seedColor.toLowerCase();
  dragRef.current.lastHex = normalizedSeed;

  const applyCursor = useCallback(() => {
    const el = cursorRef.current;
    if (!el) return;
    const a = axesRef.current;
    const vx = Math.min(1400, Math.abs(a.x.vel));
    const vy = Math.min(1400, Math.abs(a.y.vel));
    const stretchX = 1 + (vx - vy * 0.45) * 0.00008;
    const stretchY = 1 + (vy - vx * 0.45) * 0.00008;
    const sx = Math.max(0.86, Math.min(1.14, a.s.val * stretchX));
    const sy = Math.max(0.86, Math.min(1.14, a.s.val * stretchY));

    el.style.width = `${a.w.val.toFixed(2)}px`;
    el.style.height = `${a.h.val.toFixed(2)}px`;
    el.style.opacity = Math.max(0, Math.min(1, a.o.val)).toFixed(3);
    el.style.transform = `translate3d(${a.x.val.toFixed(2)}px, ${a.y.val.toFixed(2)}px, 0) scale(${sx.toFixed(4)}, ${sy.toFixed(4)})`;
  }, []);

  const kick = useCallback(() => {
    if (rafRef.current !== null) return;
    lastTimeRef.current = performance.now();

    const tick = (now: number) => {
      const dt = Math.min(0.032, Math.max(0.001, (now - lastTimeRef.current) / 1000));
      lastTimeRef.current = now;
      const a = axesRef.current;
      let active = false;
      active = stepAxis(a.x, 360, 26, dt) || active;
      active = stepAxis(a.y, 360, 26, dt) || active;
      active = stepAxis(a.w, 360, 26, dt) || active;
      active = stepAxis(a.h, 360, 26, dt) || active;
      active = stepAxis(a.s, 380, 28, dt) || active;
      active = stepAxis(a.o, 380, 36, dt) || active;
      applyCursor();
      if (active) {
        rafRef.current = requestAnimationFrame(tick);
      } else {
        rafRef.current = null;
      }
    };

    rafRef.current = requestAnimationFrame(tick);
  }, [applyCursor]);

  const syncCursor = useCallback((hex: string, instant: boolean) => {
    const idx = PALETTE_PRESETS.findIndex((p) => p.hex === hex.toLowerCase());
    const a = axesRef.current;
    const reduced = Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);

    if (idx >= 0) {
      const btn = btnRefs.current[idx];
      if (!btn || btn.offsetWidth <= 0) return;
      const rx = btn.offsetLeft;
      const ry = btn.offsetTop;
      const rw = btn.offsetWidth;
      const rh = btn.offsetHeight;
      const wasHidden = a.o.target === 0;

      if (instant || !initRef.current || reduced) {
        if (rafRef.current !== null) {
          cancelAnimationFrame(rafRef.current);
          rafRef.current = null;
        }
        a.x.val = a.x.target = rx;
        a.x.vel = 0;
        a.y.val = a.y.target = ry;
        a.y.vel = 0;
        a.w.val = a.w.target = rw;
        a.w.vel = 0;
        a.h.val = a.h.target = rh;
        a.h.vel = 0;
        a.s.val = a.s.target = 1;
        a.s.vel = 0;
        a.o.val = a.o.target = 1;
        a.o.vel = 0;
        initRef.current = true;
        applyCursor();
        return;
      }
      if (wasHidden) {
        a.x.val = rx;
        a.y.val = ry;
        a.w.val = rw;
        a.h.val = rh;
        a.s.val = 0.88;
      }
      a.x.target = rx;
      a.y.target = ry;
      a.w.target = rw;
      a.h.target = rh;
      a.s.target = 1;
      a.o.target = 1;
      kick();
    } else {
      if (instant || reduced) {
        if (rafRef.current !== null) {
          cancelAnimationFrame(rafRef.current);
          rafRef.current = null;
        }
        a.s.val = a.s.target = 0.86;
        a.s.vel = 0;
        a.o.val = a.o.target = 0;
        a.o.vel = 0;
        applyCursor();
        return;
      }
      a.s.target = 0.86;
      a.o.target = 0;
      kick();
    }
  }, [applyCursor, kick]);

  useEffect(() => {
    setHexDraft(seedColor);
  }, [seedColor, open]);

  useEffect(() => {
    if (!open) {
      initRef.current = false;
      return;
    }
    const raf = requestAnimationFrame(() => syncCursor(seedColor, true));
    return () => cancelAnimationFrame(raf);
  }, [open, syncCursor]);

  useEffect(() => {
    if (!open) return;
    syncCursor(seedColor, false);
  }, [seedColor, open, syncCursor]);

  useEffect(() => {
    const grid = gridRef.current;
    if (!grid || !open || typeof ResizeObserver === 'undefined') return;
    const obs = new ResizeObserver(() => {
      syncCursor(dragRef.current.lastHex, true);
    });
    obs.observe(grid);
    return () => obs.disconnect();
  }, [open, syncCursor]);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, []);

  const applyHex = (raw: string) => {
    setHexDraft(raw);
    const norm = normalizeHex(raw);
    if (norm) onSelectColor(norm);
  };

  const hitSwatch = (clientX: number, clientY: number) => {
    for (let i = 0; i < PALETTE_PRESETS.length; i++) {
      const btn = btnRefs.current[i];
      if (!btn) continue;
      const rect = btn.getBoundingClientRect();
      if (clientX >= rect.left && clientX <= rect.right && clientY >= rect.top && clientY <= rect.bottom) {
        return i;
      }
    }
    return -1;
  };

  const handleGridPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 && e.pointerType === 'mouse') return;
    const d = dragRef.current;
    d.active = true;
    d.captured = false;
    d.suppressClick = false;
    d.startX = e.clientX;
    d.startY = e.clientY;
  };

  const handleGridPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const d = dragRef.current;
    if (!d.active) return;
    if (!d.captured) {
      if (Math.hypot(e.clientX - d.startX, e.clientY - d.startY) < 6) return;
      d.captured = true;
      try {
        e.currentTarget.setPointerCapture(e.pointerId);
      } catch {
      }
    }
    const idx = hitSwatch(e.clientX, e.clientY);
    if (idx >= 0 && PALETTE_PRESETS[idx].hex !== d.lastHex) {
      d.suppressClick = true;
      d.lastHex = PALETTE_PRESETS[idx].hex;
      onSelectColor(PALETTE_PRESETS[idx].hex);
    }
  };

  const handleGridPointerEnd = () => {
    const d = dragRef.current;
    d.active = false;
    d.captured = false;
    if (d.suppressClick) {
      setTimeout(() => {
        d.suppressClick = false;
      }, 30);
    }
  };

  return (
    <MduiDialog open={open} headline={dict.paletteTitle} onClose={onClose}>
      <div className="row-desc" style={{ marginTop: 0 }}>
        {dict.paletteDesc}
      </div>

      <div
        ref={gridRef}
        className="swatch-grid"
        onPointerDown={handleGridPointerDown}
        onPointerMove={handleGridPointerMove}
        onPointerUp={handleGridPointerEnd}
        onPointerCancel={handleGridPointerEnd}
      >
        <div ref={cursorRef} className="swatch-cursor" aria-hidden="true" />
        {PALETTE_PRESETS.map((preset, idx) => {
          const selected = preset.hex === normalizedSeed;
          return (
            <button
              type="button"
              key={preset.id}
              ref={(el) => { btnRefs.current[idx] = el; }}
              className={`swatch-item ${selected ? 'selected' : ''}`}
              onClick={() => {
                if (!dragRef.current.suppressClick) {
                  onSelectColor(preset.hex);
                }
              }}
            >
              <span className="swatch-circle" style={{ background: preset.hex }}>
                <svg
                  className="swatch-check"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="3"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <path d="M5 13l4 4L19 7" />
                </svg>
              </span>
              <span>{dict.paletteNames[preset.id] || preset.id}</span>
            </button>
          );
        })}
      </div>

      <div className="custom-color-row">
        <span className="row-label" style={{ fontSize: '13px' }}>
          {dict.paletteCustom}
        </span>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <input
            type="text"
            className="text-input"
            style={{ width: '92px', padding: '6px 8px' }}
            value={hexDraft}
            onChange={(e) => applyHex(e.target.value)}
          />
          <input
            type="color"
            className="color-picker-native"
            value={seedColor}
            onChange={(e) => applyHex(e.target.value)}
          />
        </div>
      </div>

      <div className="custom-color-row" style={{ marginTop: '8px' }}>
        <span className="row-label" style={{ fontSize: '13px' }}>
          {dict.navDockLabel}
        </span>
        <SegmentedControl
          ariaLabel={dict.navDockLabel}
          value={navDock}
          options={[
            { value: 'floating', label: dict.navDockFloating },
            { value: 'docked', label: dict.navDockDocked }
          ]}
          onChange={(next) => onSelectNavDock(next as NavDockStyle)}
        />
      </div>

      <div className="palette-preview">
        <div
          className="palette-chip-demo"
          style={{
            background: 'rgb(var(--mdui-color-primary))',
            color: 'rgb(var(--mdui-color-on-primary))'
          }}
        >
          Primary
        </div>
        <div
          className="palette-chip-demo"
          style={{
            background: 'rgb(var(--mdui-color-primary-container))',
            color: 'rgb(var(--mdui-color-on-primary-container))'
          }}
        >
          Container
        </div>
        <div
          className="palette-chip-demo"
          style={{
            background: 'rgb(var(--mdui-color-secondary-container))',
            color: 'rgb(var(--mdui-color-on-secondary-container))'
          }}
        >
          Secondary
        </div>
      </div>

      <mdui-button slot="action" variant="text" onClick={() => onSelectColor(DEFAULT_SEED_COLOR)}>
        {dict.resetBtn}
      </mdui-button>
      <mdui-button slot="action" variant="filled" onClick={onClose}>
        {dict.doneBtn}
      </mdui-button>
    </MduiDialog>
  );
}
