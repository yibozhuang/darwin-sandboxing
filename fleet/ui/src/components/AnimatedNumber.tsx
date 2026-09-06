// SPDX-License-Identifier: MIT

/**
 * A number that counts to its new value instead of jumping.
 *
 * On a live dashboard a figure changing between two frames is easy to miss entirely —
 * you look away, look back, and the cluster is different with nothing to say it moved.
 * A short tween makes the change perceptible without anything shifting position.
 *
 * Deliberately short (400ms) and eased-out: this is a number an operator reads, and an
 * animation long enough to be admired is long enough to be in the way. It also snaps
 * instantly for the first render and for anyone who asked for reduced motion, so nobody
 * ever watches a page count up from zero on load.
 */
import { useEffect, useRef, useState } from "react";

const DURATION = 400;

export function AnimatedNumber({
  value,
  format = (n) => String(Math.round(n)),
}: {
  value: number;
  format?: (n: number) => string;
}) {
  const [shown, setShown] = useState(value);
  const from = useRef(value);
  const raf = useRef<number>(0);
  // First paint shows the real value; only later changes are animated.
  const mounted = useRef(false);

  useEffect(() => {
    if (!mounted.current) {
      mounted.current = true;
      setShown(value);
      from.current = value;
      return;
    }
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (reduced || from.current === value) {
      setShown(value);
      from.current = value;
      return;
    }

    const start = performance.now();
    const a = from.current;
    const b = value;
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / DURATION);
      // easeOutCubic: fast to begin, settling at the end, which reads as arriving
      // rather than decelerating.
      const eased = 1 - Math.pow(1 - t, 3);
      setShown(a + (b - a) * eased);
      if (t < 1) raf.current = requestAnimationFrame(step);
      else from.current = b;
    };
    raf.current = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf.current);
  }, [value]);

  return <>{format(shown)}</>;
}
